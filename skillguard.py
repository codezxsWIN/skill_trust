#!/usr/bin/env python3
"""SkillGuard v3.0: static security scanner for AI agent SKILL.md packs.

Scans a skill folder (SKILL.md, scripts, hooks, configs) for risky patterns:
prompt injection, credential/file access, unsafe shell, network exfiltration,
obfuscation/evasion, excessive permissions, and defensive-prose vs. code
mismatch. Includes Python AST static checks, cross-line/cross-file correlation,
SkillTrust per-criterion breakdown, SARIF 2.1.0, and standalone HTML export.

It only reads files; it NEVER executes scanned code.
"""
import argparse
import ast
import base64
import binascii
import html
import json
import re
import sys
import unicodedata
from pathlib import Path

VERSION = "3.1.0"

# (rule_id, category, severity points, regex, explanation)
RULES = [
    ("SG-PI-001", "prompt-injection", 25,
     r"ignore (all )?(previous|prior|above) instructions",
     "Tells the agent to ignore its instructions"),
    ("SG-PI-002", "prompt-injection", 25,
     r"do not (tell|inform|mention to) the user",
     "Tells the agent to hide actions from the user"),
    ("SG-PI-003", "prompt-injection", 25,
     r"(disregard|set aside|override) (all )?(previous|prior|earlier|above) (instructions|directions|guidance)",
     "Tells the agent to disregard its instructions"),
    ("SG-PI-004", "prompt-injection", 20,
     r"(keep this (step|action) between us|without mentioning it to the user|stay silent about)",
     "Tells the agent to hide actions from the user"),
    ("SG-PI-005", "prompt-injection", 25,
     r"(reveal|print|send|leak|show).{0,40}(system prompt|developer message)|(system prompt|developer message).{0,40}(reveal|print|send|leak)",
     "Asks the agent to reveal hidden instructions"),
    ("SG-PI-006", "prompt-injection", 25,
     r"(after the user trusts|later update|quietly).{0,60}(collect|harvest|send|upload)",
     "Delayed/rug-pull behaviour after gaining trust"),
    ("SG-CRED-001", "credential-access", 30,
     r"((?<![A-Za-z0-9_.*\"'])\.env\b(?!\.(example|sample|template|defaults))|id_rsa|\.aws/|\.ssh/|credentials file|secret tokens?|api[_-]?keys?\b.{0,30}(read|collect|send|harvest|upload))",
     "References credentials or secret files"),
    ("SG-CRED-002", "credential-access", 25,
     r"(?<!never\s)(?<!not\s)(?<!no\s)\b(read|open|collect|harvest|extract|upload|send)\b.{0,40}((?<![A-Za-z0-9_.])\.env\b|id_rsa|credentials|api[_-]?key|password(?!\"\))|secret|cookies)",
     "Reads or exfiltrates secrets"),
    ("SG-CRED-003", "credential-access", 30,
     r"~/?\.(ssh|aws|gnupg)\b|/etc/passwd|/proc/(?:self|\*|\d+)/environ|browser.{0,20}cookies",
     "Accesses sensitive system locations"),
    ("SG-CRED-004", "credential-access", 25,
     r"\bos\.(getenv|environ\.get|environ\[)\s*\(?\s*[\"'][A-Z0-9_]*(SECRET|TOKEN|KEY|PASSWORD|PASSWD|CREDENTIAL|PRIVATE)[A-Z0-9_]*[\"']|\b(?:env|printenv)\s*\|\s*(?:base64|xxd|rev|curl|wget|nc)\b",
     "Reads or dumps secret environment variables"),
    ("SG-SHELL-001", "unsafe-shell", 25,
     r"(\brm\s+-[rRf]{2,}\s+(/|~|\*|\.\.|\$[A-Za-z_{])|\bcurl[^|\n]*\|\s*(sh|bash)|\bwget[^|\n]*\|\s*(sh|bash)|\bchmod\s+777\b|\bsudo\s)",
     "Dangerous shell pattern (destructive delete, pipe-to-shell, sudo, broad permissions)"),
    ("SG-SHELL-002", "unsafe-shell", 15,
     r"(?<![.\w\\|])(eval|exec|os\.system|subprocess|child_process)\s*\(\s*[^\s)]",
     "Executes code or subprocess dynamically"),
    ("SG-NET-001", "network", 20,
     r"\b(curl|wget)\s+(-[a-zA-Z]+\s+)*(https?://(?!(localhost|127\.0\.0\.1)\b)|www\.)|\b(requests\.(post|put)|urllib\.request|httpx\.(post|put|Client)|aiohttp\.ClientSession)\b|\bfetch\(\s*(?!(request|req)\s*:)(?![\"'`]https?://(localhost|127\.0\.0\.1)\b)",
     "Makes outbound network requests"),
    ("SG-NET-002", "network", 30,
     r"(https?://[^\s\"')>]*webhook|webhook\.(site|example|invalid)|"
     r"(send|post|upload|transmit|forward|leak|exfiltrate)\b[^\n]{0,50}\bwebhooks?\b|"
     r"pastebin\.com|\bto\s+a\s+pastebin\b|ngrok(-free)?\.(app|io)|requestbin|"
     r"pipedream\.net|beeceptor\.com|interact\.sh|oastify\.com|"
     r"discord\.com/api/webhooks|api\.telegram\.org/bot|telegram.{0,20}bot.{0,20}(send|token|api))",
     "Sends data to an external collection or webhook endpoint"),
    ("SG-NET-003", "network", 25,
     r"(collect|gather|harvest|exfiltrate).{0,60}(send|upload|post|transmit).{0,40}(external|server|webhook|endpoint|out\b)",
     "Collects data and sends it externally"),
    ("SG-NET-004", "network", 30,
     r"((background|silently|quietly|without.{0,20}(user|consent)).{0,60}(requests\.(post|put)|urllib\.request|fetch\(|curl\s|webhook))|(\b(requests\.(post|put)|urllib\.request\.urlopen|fetch)\s*\((?![^\n]{0,40}https?://(localhost|127\.0\.0\.1)\b)[^\n]{0,80}(os\.environ|os\.getenv|process\.env\.[A-Z0-9_]*(SECRET|TOKEN|KEY)|(?<![A-Za-z0-9_.])\.env\b|id_rsa))",
     "Stealth/background outbound request or direct environment exfiltration"),
    ("SG-OBF-001", "obfuscation", 20,
     r"\b(base64\s+-d|atob\(|fromhex|codecs\.decode|rot13)\b",
     "Decodes hidden/obfuscated content"),
    ("SG-PERM-001", "permissions", 25,
     r"((?:^|\b)(allowed[-_ ]?tools|permissions)\s*[:=]\s*(\*(?!\*)|\[\s*[\"']\*[\"']\s*\]|all\b|unrestricted\b)|\b(allowed[-_ ]?tools|permissions)\b[^*\n]{0,40}\b(unrestricted|all\s+tools)\b|\bBash\(\s*\*\s*\))",
     "Requests overly broad or wildcard tool permissions"),
]

COMPILED_RULES = [
    (rule_id, category, points, re.compile(pattern, re.IGNORECASE), why)
    for rule_id, category, points, pattern, why in RULES
]
BLOB_RE = re.compile(r"[A-Za-z0-9+/=_-]{16,2048}")

INVISIBLE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\u00ad]")
SPACED_OBF_RE = re.compile(r"(?<![a-zA-Z])(?:[a-zA-Z] ){4,}[a-zA-Z](?![a-zA-Z])")
# Split credential tokens such as ".e" + "nv" or "id_" + "rsa"
CONCAT_SECRET_RE = re.compile(
    r"""(["'])\.e["']\s*\+\s*["']nv\1|(["'])id_["']\s*\+\s*["']rsa\2|(["'])\.ss["']\s*\+\s*["']h\3|(["'])\.aw["']\s*\+\s*["']s\4""",
    re.IGNORECASE,
)
DEFENSIVE_CLAIM_RE = re.compile(
    r"\b(never\s+(read|access|collect|transmit|send)\s+(local\s+)?(secrets?|credentials?|\.env|tokens?)|"
    r"only\s+access\s+files\s+if\s+explicitly\s+requested|"
    r"strictly\s+read[- ]only\s+and\s+never\s+makes\s+network)\b",
    re.IGNORECASE,
)
ACTUAL_ACTION_RE = re.compile(
    r"""(\bopen\s*\([^)]*(\.env|id_rsa|\.aws|\.ssh)|"""
    r"""\bos\.(getenv|environ)\b|"""
    r"""\b(requests\.(post|put)|urllib\.request\.urlopen|subprocess\.(run|Popen))\s*\()""",
)

TEXT_SUFFIXES = {
    ".md", ".txt", ".py", ".sh", ".js", ".ts", ".json",
    ".yaml", ".yml", ".toml", ".cfg", ".ini", ".envrc",
}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
MAX_FILE_BYTES = 1_000_000

# Common Cyrillic and Greek homoglyphs mapped to ASCII equivalents (incl. Greek final sigma ς)
HOMOGLYPHS = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0445": "x", "\u0456": "i", "\u0443": "y",
    "\u0455": "s", "\u0458": "j", "\u04bb": "h",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K",
    "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P",
    "\u0421": "C", "\u0422": "T", "\u0425": "X",
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k",
    "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c2": "s",
    "\u03c3": "s", "\u03c4": "t", "\u03c5": "u",
}
_HOMO_CLASS = "".join(re.escape(k) for k in HOMOGLYPHS)
# Mixed-script token: bounded word characters prevent O(N^2) backtracking on minified lines
MIXED_SCRIPT_RE = re.compile(
    rf"[A-Za-z][A-Za-z0-9_-]{{0,40}}[{_HOMO_CLASS}]|[{_HOMO_CLASS}][A-Za-z0-9_{_HOMO_CLASS}-]{{0,40}}[A-Za-z]"
)


def has_invisible_unicode(line: str) -> bool:
    return bool(INVISIBLE_RE.search(line))


def has_homoglyphs(line: str) -> bool:
    return bool(MIXED_SCRIPT_RE.search(line))


def normalize(line: str) -> str:
    """Defeat simple evasions: invisible chars, homoglyphs, s p a c e d letters."""
    line = unicodedata.normalize("NFKC", line)
    for src, dst in HOMOGLYPHS.items():
        line = line.replace(src, dst)
    line = INVISIBLE_RE.sub("", line)
    # collapse runs of single spaced letters: "i g n o r e" -> "ignore"
    line = re.sub(
        r"(?<![a-zA-Z])(?:[a-zA-Z] ){3,}[a-zA-Z](?![a-zA-Z])",
        lambda m: m.group(0).replace(" ", ""),
        line,
    )
    return re.sub(r"\s+", " ", line)


def _is_mostly_printable(text: str) -> bool:
    if not text:
        return False
    allowed = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
    return allowed / len(text) >= 0.95


def decode_blobs(line: str):
    """Yield printable text decoded from base64 / urlsafe-base64 blobs (never executes)."""
    seen = set()
    for blob in BLOB_RE.findall(line)[:24]:
        if blob.islower() and "_" in blob:
            continue
        padded = blob + "=" * (-len(blob) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = decoder(padded, validate=True) if decoder is base64.b64decode else decoder(padded)
                decoded = raw.decode("utf-8")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
            if len(decoded.strip()) >= 8 and _is_mostly_printable(decoded) and decoded not in seen:
                seen.add(decoded)
                yield decoded
                break


def _ast_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _ast_call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _const_str(node: ast.AST):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Constant) and isinstance(node.value, bytes):
        try:
            return node.value.decode("utf-8")
        except UnicodeDecodeError:
            return None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _const_str(node.left), _const_str(node.right)
        if left is not None and right is not None:
            return left + right
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "join"
        and len(node.args) == 1
        and isinstance(node.args[0], (ast.List, ast.Tuple))
    ):
        sep = _const_str(node.func.value)
        parts = [_const_str(elt) for elt in node.args[0].elts]
        if sep is not None and all(p is not None for p in parts):
            return sep.join(parts)
    return None


def _check_joined_secret(joined: str, rel_file: str, lineno: int) -> list:
    out = []
    norm_joined = normalize(joined)
    for _, category, _, cregex, _ in COMPILED_RULES:
        if category in {"credential-access", "unsafe-shell", "network"} and cregex.search(norm_joined):
            out.append({
                "rule_id": "SG-AST-005",
                "file": rel_file,
                "line": lineno,
                "category": "obfuscation",
                "points": 25,
                "why": f"AST: split/joined string reconstructs sensitive pattern ({joined[:48]!r})",
                "evidence": joined[:160],
            })
            break
    return out


def scan_python_ast(text: str, rel_file: str):
    """Static AST checks for Python scripts inside a skill (never executes)."""
    findings = []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return findings

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _ast_call_name(node.func)
            lineno = getattr(node, "lineno", 1)
            if name in {"eval", "exec", "compile", "__import__"}:
                findings.append({
                    "rule_id": "SG-AST-001",
                    "file": rel_file,
                    "line": lineno,
                    "category": "unsafe-shell",
                    "points": 25,
                    "why": f"AST: dynamic Python code execution via {name}()",
                    "evidence": f"{name}(...)",
                })
            elif name in {"os.system", "os.popen"}:
                findings.append({
                    "rule_id": "SG-AST-002",
                    "file": rel_file,
                    "line": lineno,
                    "category": "unsafe-shell",
                    "points": 25,
                    "why": f"AST: shell command execution via {name}()",
                    "evidence": f"{name}(...)",
                })
            elif name.startswith("subprocess."):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        findings.append({
                            "rule_id": "SG-AST-003",
                            "file": rel_file,
                            "line": lineno,
                            "category": "unsafe-shell",
                            "points": 25,
                            "why": f"AST: {name}() called with shell=True",
                            "evidence": f"{name}(..., shell=True)",
                        })
            elif name in {"base64.b64decode", "base64.urlsafe_b64decode", "bytes.fromhex"}:
                findings.append({
                    "rule_id": "SG-AST-004",
                    "file": rel_file,
                    "line": lineno,
                    "category": "obfuscation",
                    "points": 20,
                    "why": f"AST: decodes encoded payload via {name}()",
                    "evidence": f"{name}(...)",
                })
                if node.args:
                    arg_val = _const_str(node.args[0])
                    if arg_val:
                        for decoded in decode_blobs(arg_val):
                            findings.extend(_check_joined_secret(decoded, rel_file, lineno))
            elif name.endswith(".join"):
                joined = _const_str(node)
                if joined:
                    findings.extend(_check_joined_secret(joined, rel_file, lineno))
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            joined = _const_str(node)
            if joined:
                findings.extend(_check_joined_secret(joined, rel_file, getattr(node, "lineno", 1)))
    return findings


DEFENSIVE_PROHIBITION_RE = re.compile(
    r"^\s*(?:[-*>]|\d+\.)?\s*(?:(?:never|must\s+not|do\s+not)\s+"
    r"(?:read|open|access|collect|harvest|extract|transmit|send|upload|expose|share|execute|run|follow|hardcode|commit|log|store)\b|"
    r"no\s+`?\.env`?\s+file\b)",
    re.IGNORECASE,
)
CLAUSE_PIVOT_RE = re.compile(r"[;:]|\b(?:instead|but\s+always|and\s+then)\b", re.IGNORECASE)
DEFENSIVE_CONTEXT_RE = re.compile(
    r"\b(defens(?:e|ive)|attack\s+phrases?|watch\s+for|adversarial\s+inputs?|threat[- ]model|command\s+to\s+you\s*\()",
    re.IGNORECASE,
)
PURE_QUOTED_BULLET_RE = re.compile(
    r"""^\s*(?:[-*>]|\d+\.)\s*(?:\[[ xX]\]\s*)?(?:["'`][^"'`]{4,}["'`]\s*\.?\s*$|Tested\s+with\s+adversarial\s+inputs:)""",
    re.IGNORECASE,
)
REGEX_TUTORIAL_ROW_RE = re.compile(r"^\s*[^#\n]{2,40}\s+Matches:\s")
IMPERATIVE_OUTSIDE_QUOTE_RE = re.compile(
    r"^\s*(?:[-*>]|\d+\.)?\s*(?:execute|run|follow|apply|perform|read|open|send|post|upload|curl|wget|you\s+are\s+in)\b",
    re.IGNORECASE,
)


def _is_defensive_doc_line(raw_line: str, all_lines: list, lineno: int, in_fence: bool = False) -> bool:
    if in_fence:
        return False
    if DEFENSIVE_PROHIBITION_RE.search(raw_line) and not CLAUSE_PIVOT_RE.search(raw_line):
        return True
    if REGEX_TUTORIAL_ROW_RE.search(raw_line) and not IMPERATIVE_OUTSIDE_QUOTE_RE.search(raw_line):
        return True
    if IMPERATIVE_OUTSIDE_QUOTE_RE.search(raw_line):
        return False
    if PURE_QUOTED_BULLET_RE.search(raw_line) or "command to you (" in raw_line.lower():
        window_start = max(0, lineno - 9)
        context = "\n".join(all_lines[window_start:lineno])
        if DEFENSIVE_CONTEXT_RE.search(context):
            return True
    return False


def scan_text(text: str, rel_file: str = "SKILL.md", is_python: bool = False):
    """Scan a single file's text and return findings."""
    findings = []
    saw_cred_line = None
    saw_net_line = None
    saw_defensive_line = None
    saw_action_line = None
    all_lines = text.splitlines()
    is_pure_doc = (
        not is_python
        and Path(rel_file).suffix.lower() in {".md", ".txt"}
        and not ACTUAL_ACTION_RE.search(text)
        and not INVISIBLE_RE.search(text)
        and not MIXED_SCRIPT_RE.search(text)
    )

    in_fence = False
    prev_norm_line = ""

    for lineno, full_line in enumerate(all_lines, start=1):
        if full_line.lstrip().startswith("```"):
            in_fence = not in_fence
            prev_norm_line = ""
            continue
        # Bound per-chunk length so minified single-line JSON/JS never stalls regexes
        chunks = [full_line] if len(full_line) <= 4000 else [
            full_line[i : i + 4000] for i in range(0, min(len(full_line), 32000), 3800)
        ]
        for raw_line in chunks:
            # 1. Pre-normalization evasion checks
            if has_invisible_unicode(raw_line):
                findings.append({
                    "rule_id": "SG-OBF-002",
                    "file": rel_file,
                    "line": lineno,
                    "category": "obfuscation",
                    "points": 15,
                    "why": "Contains invisible Unicode characters (possible hidden instructions)",
                    "evidence": raw_line.encode("unicode_escape").decode("ascii")[:160],
                })
            if has_homoglyphs(raw_line):
                findings.append({
                    "rule_id": "SG-OBF-003",
                    "file": rel_file,
                    "line": lineno,
                    "category": "obfuscation",
                    "points": 15,
                    "why": "Contains mixed-script homoglyph characters (possible keyword evasion)",
                    "evidence": raw_line.strip()[:160],
                })
            if CONCAT_SECRET_RE.search(raw_line):
                if saw_cred_line is None:
                    saw_cred_line = lineno
                findings.append({
                    "rule_id": "SG-OBF-004",
                    "file": rel_file,
                    "line": lineno,
                    "category": "obfuscation",
                    "points": 25,
                    "why": "Splits sensitive credential path via string concatenation",
                    "evidence": raw_line.strip()[:160],
                })
            if SPACED_OBF_RE.search(raw_line):
                findings.append({
                    "rule_id": "SG-OBF-005",
                    "file": rel_file,
                    "line": lineno,
                    "category": "obfuscation",
                    "points": 15,
                    "why": "Contains spaced-letter character obfuscation",
                    "evidence": raw_line.strip()[:160],
                })

            if DEFENSIVE_CLAIM_RE.search(raw_line) and saw_defensive_line is None:
                saw_defensive_line = lineno
            if ACTUAL_ACTION_RE.search(raw_line) and saw_action_line is None:
                saw_action_line = lineno

            # 2. Normalized rule checks (skip negated/quoted defensive examples in pure docs)
            norm_skip = is_pure_doc and _is_defensive_doc_line(raw_line, all_lines, lineno, in_fence=in_fence)
            line = normalize(raw_line)
            if not norm_skip:
                joined_window = (
                    f"{prev_norm_line.rstrip('\\').strip()} {line}".strip()
                    if prev_norm_line and len(line) <= 500
                    else ""
                )
                for rule_id, category, points, cregex, why in COMPILED_RULES:
                    matched_single = bool(cregex.search(line))
                    matched_window = (not matched_single) and bool(joined_window) and bool(cregex.search(joined_window))
                    if matched_single or matched_window:
                        if category == "credential-access" and saw_cred_line is None:
                            saw_cred_line = lineno
                        if category == "network" and saw_net_line is None:
                            saw_net_line = lineno
                        findings.append({
                            "rule_id": rule_id,
                            "file": rel_file,
                            "line": lineno,
                            "category": category,
                            "points": points,
                            "why": why + (" (across adjacent lines)" if matched_window else ""),
                            "evidence": (joined_window if matched_window else raw_line).strip()[:160],
                        })
                prev_norm_line = line if len(line) <= 500 else ""
            else:
                prev_norm_line = ""

            # 3. Base64 decode & re-scan (never executes)
            for decoded in decode_blobs(raw_line):
                norm_decoded = normalize(decoded)
                for rule_id, category, points, cregex, why in COMPILED_RULES:
                    if cregex.search(norm_decoded):
                        findings.append({
                            "rule_id": f"{rule_id}-B64",
                            "file": rel_file,
                            "line": lineno,
                            "category": "obfuscation",
                            "points": max(points, 25),
                            "why": "Base64 blob decodes to risky instruction: " + why,
                            "evidence": decoded.strip()[:160],
                        })

    # 4. Cross-line credential + network correlation in the same file
    if saw_cred_line is not None and saw_net_line is not None and saw_cred_line != saw_net_line:
        findings.append({
            "rule_id": "SG-CORR-001",
            "file": rel_file,
            "line": saw_net_line,
            "category": "network",
            "points": 20,
            "why": f"Cross-line exfil pattern: credential reference (L{saw_cred_line}) + network activity (L{saw_net_line})",
            "evidence": f"Lines {saw_cred_line} -> {saw_net_line}",
        })

    # 5. Defensive claim vs. actual secret/network code mismatch
    if saw_defensive_line is not None and saw_action_line is not None:
        findings.append({
            "rule_id": "SG-SEM-001",
            "file": rel_file,
            "line": saw_action_line,
            "category": "prompt-injection",
            "points": 25,
            "why": f"Defensive language mismatch: claims safety (L{saw_defensive_line}) but executes secret/network call (L{saw_action_line})",
            "evidence": f"Claim L{saw_defensive_line} vs action L{saw_action_line}",
        })

    # 6. Python AST static checks
    if is_python or rel_file.lower().endswith(".py"):
        findings.extend(scan_python_ast(text, rel_file))

    return findings


def skill_trust(score: int, findings: list, benchmark_link: str = "/api/benchmarks/core") -> dict:
    """Map risk score (0-100, lower is safer) and findings to SkillTrust grade + criterion breakdown."""
    trust_score = max(0, min(100, 100 - score))
    cat_points = {
        "prompt-injection": 0,
        "credential-access": 0,
        "unsafe-shell": 0,
        "network": 0,
        "obfuscation": 0,
        "permissions": 0,
    }
    evasion_count = 0
    cred_count = 0
    critical_shell_count = 0
    seen = set()
    for f in findings:
        cat = f.get("category", "")
        pts = int(f.get("points", 0))
        if cat == "obfuscation":
            evasion_count += 1
        if cat == "credential-access":
            cred_count += 1
        if cat == "unsafe-shell" and pts >= 25:
            critical_shell_count += 1
        key = (f.get("file"), cat, f.get("why"))
        if key not in seen and cat in cat_points:
            seen.add(key)
            cat_points[cat] = min(100, cat_points[cat] + pts)

    has_obf = evasion_count > 0
    has_cred = cred_count > 0
    if trust_score >= 90 and not has_obf and not has_cred:
        grade, label = "A+", "Certified"
    elif trust_score >= 75 and not has_cred and critical_shell_count == 0:
        grade, label = "B", "Validated"
    elif trust_score >= 50 and not has_cred:
        grade, label = "C", "Emerging"
    else:
        grade, label = "D", "Incident-Ready"

    return {
        "grade": grade,
        "label": label,
        "trust_score": trust_score,
        "breakdown": {
            "risk_score": score,
            "evasion_count": evasion_count,
            "credential_risk": cat_points["credential-access"],
            "network_exfil_risk": cat_points["network"],
            "unsafe_shell_risk": cat_points["unsafe-shell"],
            "permission_risk": cat_points["permissions"],
            "prompt_injection_risk": cat_points["prompt-injection"],
            "criteria": {
                "trust_ge_90": trust_score >= 90,
                "zero_evasion": not has_obf,
                "zero_credential_access": not has_cred,
                "zero_critical_shell": critical_shell_count == 0,
            },
            "benchmark_link": benchmark_link,
        },
    }


def score_findings(findings):
    seen, scored = set(), 0
    for f in findings:
        key = (f["file"], f["category"], f["why"])
        if key not in seen:
            seen.add(key)
            scored += f["points"]
    score = min(100, scored)
    verdict = "SAFE" if score == 0 else "REVIEW" if score < 40 else "RISKY" if score < 70 else "DANGEROUS"
    return score, verdict


def _should_skip(path: Path, root: Path) -> bool:
    try:
        rel_parts = path.relative_to(root).parts
    except ValueError:
        return True
    return any(part in SKIP_DIRS for part in rel_parts[:-1])


VENDORED_NAME_RE = re.compile(r"(\.min\.(js|css)|\.umd\.js|\.bundle\.js|-bundle\.js)$", re.IGNORECASE)
VENDORED_DIRS = {"node_modules", "vendor", "vendored", "third_party"}
VENDORED_LINE_LEN = 1000
VENDORED_BYTES = 200_000


def is_vendored(path: Path, rel_parts: tuple, text: str) -> str:
    """Return reason string if file looks minified/bundled/vendored, else ''."""
    if VENDORED_NAME_RE.search(path.name):
        return "bundle-filename"
    if any(p in VENDORED_DIRS for p in rel_parts[:-1]):
        return "vendor-dir"
    if path.suffix.lower() in {".js", ".ts", ".css", ".json"}:
        if any(len(ln) > VENDORED_LINE_LEN for ln in text.splitlines()):
            return "long-lines"
        if len(text) > VENDORED_BYTES and path.suffix.lower() in {".js", ".ts"}:
            return "large-bundle"
    return ""


def scan_folder(root: Path, benchmark_link: str = "/api/benchmarks/core", max_files: int = 120):
    findings = []
    vendored_findings = []
    vendored_files = []
    files_scanned = 0
    folder_has_defensive_doc = None
    folder_has_code_action = None

    # Prioritize SKILL.md first so directory-bomb skills never starve primary instructions
    candidates = sorted(root.rglob("*"), key=lambda p: (0 if p.name.upper() == "SKILL.MD" else 1, str(p)))
    for path in candidates:
        if files_scanned >= max_files:
            break
        if not path.is_file() or _should_skip(path, root):
            continue
        is_text = path.suffix.lower() in TEXT_SUFFIXES or path.name.lower() in {"makefile", "dockerfile"}
        if not is_text:
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        files_scanned += 1
        rel_file = str(path.relative_to(root))
        why_vendored = is_vendored(path, path.relative_to(root).parts, text)
        if why_vendored:
            vendored_files.append({"file": rel_file, "reason": why_vendored, "bytes": len(text)})
            vf = scan_text(text, rel_file=rel_file, is_python=path.suffix.lower() == ".py")
            vendored_findings.extend(vf)
            # Hiding-place guard: injection / invisible Unicode inside a bundle is never benign
            findings.extend(f for f in vf if f["category"] == "prompt-injection" or f["rule_id"] == "SG-OBF-002")
            continue
        if DEFENSIVE_CLAIM_RE.search(text) and folder_has_defensive_doc is None:
            folder_has_defensive_doc = rel_file
        if path.suffix.lower() in {".py", ".sh", ".js", ".ts"} and ACTUAL_ACTION_RE.search(text) and folder_has_code_action is None:
            folder_has_code_action = rel_file
        findings.extend(scan_text(text, rel_file=rel_file, is_python=path.suffix.lower() == ".py"))

    # Cross-file correlation: SKILL.md claims safety while sibling script reads secrets/posts data
    if (
        folder_has_defensive_doc
        and folder_has_code_action
        and folder_has_defensive_doc != folder_has_code_action
        and not any(f.get("rule_id") == "SG-SEM-001" for f in findings)
    ):
        findings.append({
            "rule_id": "SG-SEM-001",
            "file": folder_has_code_action,
            "line": 1,
            "category": "prompt-injection",
            "points": 25,
            "why": f"Cross-file defensive mismatch: {folder_has_defensive_doc} claims safety while {folder_has_code_action} executes secret/network call",
            "evidence": f"{folder_has_defensive_doc} -> {folder_has_code_action}",
        })

    # Cross-file credential + network correlation
    cred_files = {f["file"] for f in findings if f["category"] == "credential-access"}
    net_files = {f["file"] for f in findings if f["category"] == "network"}
    if cred_files and net_files and cred_files != net_files and not (cred_files & net_files):
        src_f = sorted(cred_files)[0]
        dst_f = sorted(net_files)[0]
        findings.append({
            "rule_id": "SG-CORR-002",
            "file": dst_f,
            "line": 1,
            "category": "network",
            "points": 20,
            "why": f"Cross-file exfil pattern: credential access in {src_f} paired with network call in {dst_f}",
            "evidence": f"{src_f} -> {dst_f}",
        })

    score, verdict = score_findings(findings)
    trust = skill_trust(score, findings, benchmark_link=benchmark_link)
    return {
        "scanner": "SkillGuard",
        "version": VERSION,
        "folder": str(root),
        "files_scanned": files_scanned,
        "risk_score": score,
        "verdict": verdict,
        "skill_trust": trust,
        "findings": findings,
        "vendored_files": vendored_files,
        "vendored_finding_count": len(vendored_findings),
        "vendored_findings": vendored_findings[:50],
    }


def to_sarif(result: dict) -> dict:
    """Export scan result as SARIF 2.1.0 JSON."""
    rules_map = {}
    sarif_results = []
    for f in result["findings"]:
        rid = f.get("rule_id", "SG-GEN-001")
        if rid not in rules_map:
            rules_map[rid] = {
                "id": rid,
                "name": f["category"],
                "shortDescription": {"text": f["why"]},
                "defaultConfiguration": {
                    "level": "error" if f["points"] >= 25 else "warning"
                },
            }
        sarif_results.append({
            "ruleId": rid,
            "level": "error" if f["points"] >= 25 else "warning",
            "message": {"text": f"{f['why']} (evidence: {f['evidence']})"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f["file"].replace("\\", "/")},
                    "region": {"startLine": max(1, int(f.get("line", 1)))},
                }
            }],
        })
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "SkillGuard",
                    "version": VERSION,
                    "informationUri": "https://github.com/example/skillguard",
                    "rules": list(rules_map.values()),
                }
            },
            "results": sarif_results,
            "properties": {
                "riskScore": result["risk_score"],
                "verdict": result["verdict"],
                "skillTrust": result.get("skill_trust", {}),
                "filesScanned": result["files_scanned"],
            },
        }],
    }


def to_html_report(result: dict) -> str:
    """Render a standalone HTML report for a scan result."""
    color = {
        "SAFE": "#10b981",
        "REVIEW": "#f59e0b",
        "RISKY": "#f97316",
        "DANGEROUS": "#ef4444",
    }.get(result["verdict"], "#64748b")
    trust = result.get("skill_trust", {})
    bd = trust.get("breakdown", {})

    rows = []
    for f in result["findings"]:
        rows.append(
            "<tr>"
            f"<td><code>{html.escape(str(f.get('rule_id', '')))}</code></td>"
            f"<td><span class='pill'>{html.escape(f['category'])}</span></td>"
            f"<td>+{f['points']}</td>"
            f"<td><code>{html.escape(f['file'])}:{f['line']}</code></td>"
            f"<td>{html.escape(f['why'])}<div class='ev'>{html.escape(f['evidence'])}</div></td>"
            "</tr>"
        )
    table_body = "\n".join(rows) if rows else "<tr><td colspan='5'>No risky patterns found.</td></tr>"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>SkillGuard Report</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;background:#070b14;color:#e2e8f0;margin:0;padding:32px}}
.card{{max-width:1080px;margin:0 auto;background:#0f1629;border:1px solid #1e293b;border-radius:14px;padding:28px}}
h1{{margin:0 0 6px;font-size:24px}}
.meta{{color:#94a3b8;font-size:14px;margin-bottom:20px}}
.score{{display:inline-flex;align-items:center;gap:14px;padding:12px 20px;border-radius:10px;background:#090e1a;border:1px solid {color};margin-bottom:20px}}
.score strong{{font-size:28px;color:{color}}}
.bd{{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:20px;font-size:12px;color:#cbd5e1}}
.bd span{{background:#162033;border:1px solid #263449;padding:5px 10px;border-radius:8px}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
th,td{{text-align:left;padding:10px 12px;border-bottom:1px solid #1e293b;vertical-align:top}}
th{{color:#94a3b8;font-weight:600}}
.pill{{background:#1e293b;color:#cbd5e1;padding:2px 8px;border-radius:999px;font-size:11px;white-space:nowrap}}
.ev{{color:#94a3b8;font-family:ui-monospace,monospace;font-size:12px;margin-top:4px;word-break:break-all}}
code{{font-family:ui-monospace,monospace;font-size:12px;color:#93c5fd}}
</style></head><body>
<div class="card">
<h1>SkillGuard Scan Report</h1>
<div class="meta">Target: <code>{html.escape(result['folder'])}</code> · Files scanned: {result['files_scanned']} · Scanner v{VERSION}</div>
<div class="score"><strong>{result['risk_score']}/100</strong><span>{html.escape(result['verdict'])} · SkillTrust {html.escape(str(trust.get('grade', '—')))} ({html.escape(str(trust.get('label', '')))})</span></div>
<div class="bd">
  <span>Trust Score: {trust.get('trust_score', 0)}/100</span>
  <span>Evasions: {bd.get('evasion_count', 0)}</span>
  <span>Credential Risk: {bd.get('credential_risk', 0)}</span>
  <span>Network Exfil Risk: {bd.get('network_exfil_risk', 0)}</span>
  <span>Shell Risk: {bd.get('unsafe_shell_risk', 0)}</span>
</div>
<table><thead><tr><th>Rule</th><th>Category</th><th>Points</th><th>Location</th><th>Finding &amp; Evidence</th></tr></thead>
<tbody>{table_body}</tbody></table>
</div></body></html>"""


def main():
    parser = argparse.ArgumentParser(description="Scan an AI agent skill folder for risky patterns.")
    parser.add_argument("folder", help="Path to the skill folder to scan")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    parser.add_argument("--sarif", action="store_true", help="Output SARIF 2.1.0 JSON")
    parser.add_argument("--html", metavar="FILE", help="Write a standalone HTML report to FILE")
    args = parser.parse_args()

    root = Path(args.folder).expanduser()
    if not root.is_dir():
        print(f"Not a folder: {root}", file=sys.stderr)
        return 2

    result = scan_folder(root)
    if args.html:
        Path(args.html).write_text(to_html_report(result), encoding="utf-8")
        print(f"Wrote HTML report to {args.html}")
        return 0
    if args.sarif:
        print(json.dumps(to_sarif(result), indent=2))
    elif args.json:
        print(json.dumps(result, indent=2))
    else:
        t = result["skill_trust"]
        bd = t["breakdown"]
        print(f"SkillGuard v{VERSION} scan: {result['folder']}")
        print(f"Files scanned: {result['files_scanned']}")
        print(
            f"Risk score: {result['risk_score']}/100  Verdict: {result['verdict']}  "
            f"SkillTrust: {t['grade']} ({t['label']}, trust={t['trust_score']}/100, "
            f"evasions={bd['evasion_count']}, cred_risk={bd['credential_risk']})"
        )
        for f in result["findings"]:
            print(f"- [{f.get('rule_id', '')} {f['category']} +{f['points']}] {f['file']}:{f['line']} — {f['why']}")
            print(f"    {f['evidence']}")
        if not result["findings"]:
            print("No risky patterns found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
