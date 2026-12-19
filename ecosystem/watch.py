#!/usr/bin/env python3
"""SkillGuard file watcher & persistent event log writer (pure Python stdlib).

Writes scan-on-save, exfil-alert, manual-scan, and webhook delivery events to
ecosystem/events.jsonl so the Web UI Live Events tab can stream/inspect them.
"""
import argparse
import json
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from skillguard import SKIP_DIRS, TEXT_SUFFIXES, scan_folder  # noqa: E402

EVENTS_LOG = Path(__file__).resolve().parent / "events.jsonl"
MAX_LOG_LINES = 500
_LOG_LOCK = threading.Lock()


def snapshot(folder: Path) -> dict:
    out = {}
    for p in folder.rglob("*"):
        if not p.is_file():
            continue
        try:
            rel_parts = p.relative_to(folder).parts
        except ValueError:
            continue
        if any(part in SKIP_DIRS for part in rel_parts[:-1]):
            continue
        if p.suffix.lower() in TEXT_SUFFIXES or p.name.lower() in {"makefile", "dockerfile"}:
            try:
                out[str(p)] = p.stat().st_mtime_ns
            except OSError:
                continue
    return out


def append_event(event: dict, log_path: Path = EVENTS_LOG) -> dict:
    record = {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        **event,
    }
    with _LOG_LOCK:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        lines = []
        if log_path.exists():
            try:
                lines = log_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                lines = []
        lines.append(json.dumps(record))
        if len(lines) > MAX_LOG_LINES:
            lines = lines[-MAX_LOG_LINES:]
        log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return record


def read_events(limit: int = 100, log_path: Path = EVENTS_LOG) -> list:
    if not log_path.exists():
        return []
    out = []
    for line in reversed(log_path.read_text(encoding="utf-8", errors="ignore").splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
        if len(out) >= limit:
            break
    return out


def clear_events(log_path: Path = EVENTS_LOG):
    with _LOG_LOCK:
        if log_path.exists():
            log_path.write_text("", encoding="utf-8")


def post_webhook(url: str, payload: dict) -> dict:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return {"sent": False, "error": "Webhook URL must use http:// or https://", "url": url}
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "SkillGuard-Watch/3.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return {"sent": True, "status_code": resp.status, "url": url}
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ValueError) as exc:
        return {"sent": False, "error": str(exc), "url": url}


def record_scan_event(
    result: dict,
    source: str = "watch",
    threshold: int = 25,
    webhook: str = "",
    log_path: Path = EVENTS_LOG,
) -> dict:
    has_net_or_cred = any(f.get("category") in {"network", "credential-access"} for f in result.get("findings", []))
    is_alert = result["risk_score"] >= threshold
    event_type = (
        "exfil-alert"
        if (is_alert and has_net_or_cred)
        else "risk-alert"
        if is_alert
        else "scan-on-save"
        if source == "watch"
        else "manual-scan"
    )
    top_rules = sorted({f.get("rule_id", "") for f in result.get("findings", []) if f.get("rule_id")})[:6]
    payload = {
        "event": event_type,
        "source": source,
        "folder": result["folder"],
        "risk_score": result["risk_score"],
        "verdict": result["verdict"],
        "skill_trust": {
            "grade": result["skill_trust"]["grade"],
            "label": result["skill_trust"]["label"],
            "trust_score": result["skill_trust"]["trust_score"],
        },
        "finding_count": len(result.get("findings", [])),
        "rules": top_rules,
        "webhook": None,
    }
    if webhook and is_alert:
        payload["webhook"] = post_webhook(webhook, payload)
    return append_event(payload, log_path=log_path)


def check_once(folder: Path, prev: dict, webhook: str = "", threshold: int = 25, log_path: Path = EVENTS_LOG):
    cur = snapshot(folder)
    if cur == prev:
        return cur, None
    result = scan_folder(folder)
    rec = record_scan_event(result, source="watch", threshold=threshold, webhook=webhook, log_path=log_path)
    print(json.dumps(rec))
    return cur, rec


def main():
    parser = argparse.ArgumentParser(description="Watch a skill folder, write events to events.jsonl, optional webhook.")
    parser.add_argument("folder", help="Skill folder to watch")
    parser.add_argument("--interval", type=float, default=2.0)
    parser.add_argument("--threshold", type=int, default=25)
    parser.add_argument("--webhook", default="", help="Optional HTTP POST endpoint for alerts")
    parser.add_argument("--once", action="store_true", help="Scan once, append to events.jsonl, and exit")
    args = parser.parse_args()

    folder = Path(args.folder).resolve()
    if not folder.is_dir():
        print(f"Not a folder: {folder}", file=sys.stderr)
        return 2
    prev = {}
    if args.once:
        check_once(folder, prev, args.webhook, args.threshold)
        return 0
    print(f"Watching {folder} every {args.interval}s -> {EVENTS_LOG} (threshold={args.threshold})")
    try:
        while True:
            prev, _ = check_once(folder, prev, args.webhook, args.threshold)
            time.sleep(args.interval)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
