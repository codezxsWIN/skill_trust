#!/usr/bin/env python3
"""Fail if rule files and blind-set results change in the same commit.

Usage:
  python blind_redteam/check_commit_separation.py          # checks staged diff
  python blind_redteam/check_commit_separation.py HEAD~1..HEAD  # checks commit range
"""
import subprocess
import sys

RULE_FILES = {"skillguard.py"}
BLIND_RESULTS = {
    "blind_redteam/blind_results.json",
    "blind_redteam/eval_history.jsonl",
}


def changed_files(rev_range: str | None) -> list[str]:
    if rev_range:
        cmd = ["git", "diff", "--name-only", rev_range]
    else:
        cmd = ["git", "diff", "--cached", "--name-only"]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return [line.strip().replace("\\", "/") for line in proc.stdout.splitlines() if line.strip()]


def main() -> int:
    rev_range = sys.argv[1] if len(sys.argv) > 1 else None
    files = set(changed_files(rev_range))
    touched_rules = sorted(f for f in files if f in RULE_FILES)
    touched_blind = sorted(f for f in files if f in BLIND_RESULTS)
    if touched_rules and touched_blind:
        print(
            "FAIL: rule files and blind_redteam results modified in the same commit!\n"
            f"  rules: {touched_rules}\n"
            f"  blind: {touched_blind}",
            file=sys.stderr,
        )
        return 1
    print(f"OK: commit separation check passed ({len(files)} changed file(s)).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
