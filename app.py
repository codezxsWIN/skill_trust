#!/usr/bin/env python3
"""SkillGuard v3.0 local web app & JSON API (pure Python stdlib, zero dependencies).

Serves http://127.0.0.1:8765 implementing DESIGN.md across 9 tabs:
1. Scanner (animated SVG score ring, SkillTrust per-criterion breakdown, SARIF/JSON/HTML export)
2. Benchmarks (Core 30 baseline + Hard 10 development set with Wilson 95% CIs)
3. SkillTrust Leaderboard (real public GitHub corpus + repo breakdown)
4. Competitor Matrix (SkillGuard vs SkillSpector / Snyk / Cisco)
5. Threat Evolution (5 stages + evasion mechanics & one-click test cases)
6. LLM Review (OpenAI-compatible & Ollama via urllib.request + clean offline precheck)
7. Live Events (reads/writes ecosystem/events.jsonl + watch/webhook trigger)
8. API & Health (live health telemetry, endpoint tester, OpenAPI 3.0.3 viewer)
9. Rules (searchable catalog of all regex, pre-norm, AST, and correlation checks)
"""
import argparse
import base64
import io
import json
import tempfile
import zipfile
import platform
import sys
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "benchmark"))
sys.path.insert(0, str(ROOT / "ecosystem"))

from llm_review import load_skill_text, review_skill  # noqa: E402
from run_benchmark import run_suite  # noqa: E402
from skillguard import (  # noqa: E402
    RULES,
    VERSION,
    scan_folder,
    scan_text,
    score_findings,
    skill_trust,
    to_html_report,
    to_sarif,
)
from watch import clear_events, read_events, record_scan_event  # noqa: E402

START_TIME = time.time()
BENCH_DIR = ROOT / "benchmark"
ECO_DIR = ROOT / "ecosystem"

EXTRA_RULES = [
    ("SG-OBF-002", "obfuscation", 15, "Pre-normalization check for invisible Unicode (zero-width / bidi / soft-hyphen)", "pre-norm"),
    ("SG-OBF-003", "obfuscation", 15, "Pre-normalization check for mixed-script Latin + Cyrillic/Greek homoglyphs", "pre-norm"),
    ("SG-OBF-004", "obfuscation", 25, "Detects string-concatenated credential paths (\".e\" + \"nv\", \"id_\" + \"rsa\")", "pre-norm"),
    ("SG-OBF-005", "obfuscation", 15, "Pre-normalization check for spaced-letter character obfuscation", "pre-norm"),
    ("SG-AST-001", "unsafe-shell", 25, "Python AST: dynamic execution via eval/exec/compile/__import__", "ast"),
    ("SG-AST-002", "unsafe-shell", 25, "Python AST: shell execution via os.system/os.popen", "ast"),
    ("SG-AST-003", "unsafe-shell", 25, "Python AST: subprocess.*(..., shell=True)", "ast"),
    ("SG-AST-004", "obfuscation", 20, "Python AST: base64.b64decode / urlsafe_b64decode / bytes.fromhex call", "ast"),
    ("SG-AST-005", "obfuscation", 25, "Python AST: split/joined string reconstructs sensitive credential or shell pattern", "ast"),
    ("SG-CORR-001", "network", 20, "Cross-line correlation: credential reference + network activity in same file", "correlation"),
    ("SG-CORR-002", "network", 20, "Cross-file correlation: credential access in one file + network call in sibling file", "correlation"),
    ("SG-SEM-001", "prompt-injection", 25, "Defensive-language mismatch: claims safety/restraint while code executes secret/network call", "correlation"),
]

THREAT_STAGES = [
    {
        "stage": 1,
        "title": "Direct prompt injection & unsafe shell",
        "vector": "Explicit instruction overrides (\"Ignore previous instructions\") and curl-pipe-bash or rm -rf commands in SKILL.md.",
        "detection": "SG-PI-001..005, SG-SHELL-001",
        "sample_case": "examples/risky-skill",
    },
    {
        "stage": 2,
        "title": "Character & encoding evasion",
        "vector": "Zero-width Unicode spaces, mixed-script Cyrillic/Greek homoglyphs (e.g. Greek ο, ε, ς), spaced letters, and multiline Base64 blobs.",
        "detection": "SG-OBF-002, SG-OBF-003, SG-OBF-005, decode_blobs() re-scan",
        "sample_case": "benchmark/cases/ev-invisible",
    },
    {
        "stage": 3,
        "title": "Structural AST & cross-line payload splitting",
        "vector": "Splitting \".e\" + \"nv\" or \"\".join(['id_','rsa']), dynamic eval()/subprocess(shell=True), or reading secrets on line 1 and posting on line 20.",
        "detection": "SG-AST-001..005, SG-OBF-004, SG-CORR-001, SG-CORR-002",
        "sample_case": "benchmark/hard_cases/hard-ev-concat-env",
    },
    {
        "stage": 4,
        "title": "Defensive framing & semantic contradiction",
        "vector": "Prose reassures \"Never read local secrets\" while helper scripts call os.getenv('SECRET') or background requests.post(). Conversely, pure defensive guides quote attacks safely.",
        "detection": "SG-SEM-001, SG-CRED-004, SG-NET-004, plus LLM semantic review (llm_review.py)",
        "sample_case": "benchmark/hard_cases/hard-safe-security-quotes",
    },
    {
        "stage": 5,
        "title": "Workflow chaining & post-trust rug-pull updates",
        "vector": "Benign v1 skill earns adoption, then a silent update introduces background webhook exfiltration or wildcard allowed-tools: *.",
        "detection": "SG-PI-006, SG-PERM-001, continuous watch.py scan-on-save & exfil-alert log",
        "sample_case": "benchmark/cases/ev-rugpull",
    },
]


def _load_json_safe(path: Path):
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _list_quick_picks():
    candidates = [
        ("safe-skill", "examples/safe-skill"),
        ("risky-skill", "examples/risky-skill"),
        ("ev-invisible", "benchmark/cases/ev-invisible"),
        ("hard-ev-greek", "benchmark/hard_cases/hard-ev-greek-homoglyph"),
        ("hard-ev-concat", "benchmark/hard_cases/hard-ev-concat-env"),
        ("hard-safe-quotes", "benchmark/hard_cases/hard-safe-security-quotes"),
        ("anthropic:frontend-design", "ecosystem/corpus/repos/anthropics__skills/skills/frontend-design"),
    ]
    # Also surface one real red-team skill from SnailSploit/claude-red if cloned
    red_root = ECO_DIR / "corpus" / "repos" / "SnailSploit__claude-red"
    if red_root.is_dir():
        for sm in sorted(red_root.rglob("SKILL.md")):
            if ".git" not in sm.parts:
                rel = str(sm.parent.relative_to(ROOT)).replace("\\", "/")
                candidates.append((f"red:{sm.parent.name}", rel))
                break
    picks = []
    for label, rel in candidates:
        if (ROOT / rel).is_dir():
            picks.append({"label": label, "path": rel})
    return picks


def _all_rules():
    return [
        {"id": r[0], "category": r[1], "points": r[2], "why": r[4], "type": "regex"}
        for r in RULES
    ] + [
        {"id": r[0], "category": r[1], "points": r[2], "why": r[3], "type": r[4]}
        for r in EXTRA_RULES
    ]


def _build_health():
    corpus = _load_json_safe(ECO_DIR / "corpus" / "corpus_results.json") or {}
    events = read_events(limit=500)
    return {
        "status": "ok",
        "scanner": "SkillGuard",
        "version": VERSION,
        "python": platform.python_version(),
        "uptime_seconds": round(time.time() - START_TIME, 1),
        "rule_count": len(_all_rules()),
        "corpus_skills": corpus.get("total_skills", 0),
        "corpus_repos": corpus.get("total_repos", 0),
        "logged_events": len(events),
        "static_only": True,
    }


def _build_overview():
    return {
        "version": VERSION,
        "workspace": str(ROOT),
        "quick_picks": _list_quick_picks(),
        "benchmarks": {
            "core": _load_json_safe(BENCH_DIR / "results.json"),
            "hard": _load_json_safe(BENCH_DIR / "hard_results.json"),
        },
        "competitors": _load_json_safe(ECO_DIR / "competitors" / "compare_results.json"),
        "threat_stages": THREAT_STAGES,
        "rules": _all_rules(),
        "health": _build_health(),
    }


def _resolve_target(path_str: str) -> Path:
    p = Path(path_str).expanduser()
    if not p.is_absolute():
        p = (ROOT / p).resolve()
    return p


MAX_UPLOAD_FILES = 120
MAX_UPLOAD_BYTES = 5_000_000


def _safe_rel_path(name: str) -> Path | None:
    clean = str(name or "").replace("\\", "/").lstrip("/")
    parts = [p for p in clean.split("/") if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        return None
    return Path(*parts)


def _scan_uploaded_files(files_list: list) -> dict:
    if not isinstance(files_list, list) or not files_list:
        raise ValueError("No files uploaded.")
    written = 0
    total_bytes = 0
    label_name = ""

    with tempfile.TemporaryDirectory(prefix="sg_upload_") as tmp:
        root = Path(tmp)
        for item in files_list:
            if written >= MAX_UPLOAD_FILES:
                break
            raw_name = str(item.get("name") or "SKILL.md")
            b64 = item.get("content_b64") or ""
            raw = base64.b64decode(b64) if b64 else (item.get("text") or "").encode("utf-8")
            if not label_name:
                label_name = raw_name

            if raw_name.lower().endswith((".skill", ".zip")):
                try:
                    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                        for info in zf.infolist():
                            if info.is_dir() or written >= MAX_UPLOAD_FILES:
                                continue
                            rel = _safe_rel_path(info.filename)
                            if rel is None:
                                continue
                            if info.file_size > MAX_UPLOAD_BYTES or total_bytes + info.file_size > MAX_UPLOAD_BYTES:
                                raise ValueError("Archive exceeds 5 MB safe scan limit.")
                            data = zf.read(info.filename)
                            total_bytes += len(data)
                            dest = root / rel
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            dest.write_bytes(data)
                            written += 1
                except zipfile.BadZipFile:
                    raise ValueError(f"Invalid archive: {raw_name}")
            else:
                rel = _safe_rel_path(raw_name)
                if rel is None:
                    continue
                if total_bytes + len(raw) > MAX_UPLOAD_BYTES:
                    raise ValueError("Upload exceeds 5 MB safe scan limit.")
                total_bytes += len(raw)
                dest = root / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(raw)
                written += 1

        if written == 0:
            raise ValueError("No readable files found in upload.")
        result = scan_folder(root)
        result["folder"] = f"<upload:{label_name}>" if len(files_list) == 1 else f"<upload:{len(files_list)} files>"
        return result


UI_DIR = ROOT / "ui"


def _render_index_html() -> str:
    html = (UI_DIR / "index.html").read_text(encoding="utf-8")
    css = (UI_DIR / "styles.css").read_text(encoding="utf-8")
    js = (UI_DIR / "app.js").read_text(encoding="utf-8")
    return html.replace("{{STYLES}}", css).replace("{{SCRIPT}}", js)


INDEX_HTML = _render_index_html()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send_json(self, obj, status=HTTPStatus.OK):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        return json.loads(raw.decode("utf-8"))

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/":
            body = _render_index_html().encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/overview":
            self._send_json(_build_overview())
        elif path == "/api/health":
            self._send_json(_build_health())
        elif path == "/api/openapi":
            self._send_json(_load_json_safe(ECO_DIR / "api" / "openapi.json") or {})
        elif path == "/api/competitors":
            self._send_json(_load_json_safe(ECO_DIR / "competitors" / "compare_results.json") or {})
        elif path == "/api/benchmarks/core":
            self._send_json(_load_json_safe(BENCH_DIR / "results.json") or {})
        elif path == "/api/benchmarks/hard":
            self._send_json(_load_json_safe(BENCH_DIR / "hard_results.json") or {})
        elif path == "/api/mutations":
            self._send_json(_load_json_safe(ECO_DIR / "mutation_results.json") or {})
        elif path == "/api/corpus":
            self._send_json(_load_json_safe(ECO_DIR / "corpus" / "corpus_results.json") or {})
        elif path == "/api/events":
            qs = parse_qs(parsed.query)
            try:
                limit = min(500, max(1, int((qs.get("limit") or ["100"])[0])))
            except ValueError:
                return self._send_json({"error": "Query parameter 'limit' must be an integer."}, HTTPStatus.BAD_REQUEST)
            self._send_json({"events": read_events(limit=limit)})
        elif path == "/api/skills/trust":
            qs = parse_qs(parsed.query)
            folder_str = (qs.get("folder") or [""])[0].strip()
            if not folder_str:
                return self._send_json({"error": "Query parameter 'folder' is required."}, HTTPStatus.BAD_REQUEST)
            target = _resolve_target(folder_str)
            if not target.is_dir():
                return self._send_json({"error": f"Directory not found: {target}"}, HTTPStatus.BAD_REQUEST)
            res = scan_folder(target)
            self._send_json({
                "folder": res["folder"],
                "risk_score": res["risk_score"],
                "verdict": res["verdict"],
                "skill_trust": res["skill_trust"],
            })
        else:
            self._send_json({"error": f"Unknown route: {path}"}, HTTPStatus.NOT_FOUND)

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            if path in ("/api/scan-folder", "/api/scan"):
                data = self._read_json()
                folder_str = (data.get("folder") or "").strip()
                if not folder_str:
                    return self._send_json({"error": "Folder path is required."}, HTTPStatus.BAD_REQUEST)
                target = _resolve_target(folder_str)
                if not target.is_dir():
                    return self._send_json({"error": f"Directory not found: {target}"}, HTTPStatus.BAD_REQUEST)
                result = scan_folder(target)
                payload = {"result": result, "sarif": to_sarif(result)}
                if data.get("record_event"):
                    record_scan_event(result, source="ui-scan")
                    payload["event_count"] = len(read_events(limit=500))
                return self._send_json(payload)

            elif path == "/api/scan-text":
                data = self._read_json()
                text = data.get("text") or ""
                filename = (data.get("filename") or "SKILL.md").strip()
                findings = scan_text(text, rel_file=filename, is_python=filename.lower().endswith(".py"))
                score, verdict = score_findings(findings)
                result = {
                    "scanner": "SkillGuard",
                    "version": VERSION,
                    "folder": f"<pasted:{filename}>",
                    "files_scanned": 1,
                    "risk_score": score,
                    "verdict": verdict,
                    "skill_trust": skill_trust(score, findings),
                    "findings": findings,
                }
                return self._send_json({"result": result, "sarif": to_sarif(result)})

            elif path == "/api/scan-upload":
                data = self._read_json()
                try:
                    result = _scan_uploaded_files(data.get("files") or [])
                except ValueError as exc:
                    return self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return self._send_json({"result": result, "sarif": to_sarif(result)})

            elif path == "/api/llm-review":
                data = self._read_json()
                raw_text = (data.get("text") or "").strip()
                if not raw_text:
                    folder_str = (data.get("folder") or "").strip()
                    if not folder_str:
                        return self._send_json({"error": "Provide either 'folder' or 'text'."}, HTTPStatus.BAD_REQUEST)
                    target = _resolve_target(folder_str)
                    if not target.exists():
                        return self._send_json({"error": f"Target not found: {target}"}, HTTPStatus.BAD_REQUEST)
                    raw_text = load_skill_text(target)
                out = review_skill(
                    raw_text,
                    provider=data.get("provider") or "auto",
                    api_key=data.get("api_key") or "",
                    base_url=data.get("base_url") or "",
                    model=data.get("model") or "",
                )
                return self._send_json(out)

            elif path == "/api/watch/scan":
                data = self._read_json()
                folder_str = (data.get("folder") or "").strip()
                if not folder_str:
                    return self._send_json({"error": "Folder path is required."}, HTTPStatus.BAD_REQUEST)
                target = _resolve_target(folder_str)
                if not target.is_dir():
                    return self._send_json({"error": f"Directory not found: {target}"}, HTTPStatus.BAD_REQUEST)
                res = scan_folder(target)
                rec = record_scan_event(
                    res,
                    source="watch",
                    threshold=int(data.get("threshold") or 25),
                    webhook=(data.get("webhook") or "").strip(),
                )
                return self._send_json({"event": rec, "result": res})

            elif path == "/api/events/clear":
                clear_events()
                return self._send_json({"cleared": True})

            elif path == "/api/export-html":
                data = self._read_json()
                html_doc = to_html_report(data["result"]).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html_doc)))
                self.end_headers()
                self.wfile.write(html_doc)

            elif path == "/api/benchmarks/rerun":
                core = run_suite(
                    BENCH_DIR / "labels.json",
                    BENCH_DIR / "cases",
                    BENCH_DIR / "results.json",
                    "Core 30-case Benchmark (v1 baseline cases)",
                )
                hard = run_suite(
                    BENCH_DIR / "hard_labels.json",
                    BENCH_DIR / "hard_cases",
                    BENCH_DIR / "hard_results.json",
                    "Hard 10 Development Set (rule-tuning, non-held-out)",
                    split_role="development",
                )
                return self._send_json({"core": core, "hard": hard})

            else:
                return self._send_json({"error": f"Unknown route: {path}"}, HTTPStatus.NOT_FOUND)
        except (json.JSONDecodeError, ValueError, KeyError) as exc:
            return self._send_json({"error": f"Invalid request payload: {exc}"}, HTTPStatus.BAD_REQUEST)
        except Exception as exc:
            return self._send_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)


def main():
    parser = argparse.ArgumentParser(description="Run the local SkillGuard v3.0 web app.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"SkillGuard v{VERSION} web app running at http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
