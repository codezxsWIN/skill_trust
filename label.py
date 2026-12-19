#!/usr/bin/env python3
"""Stdlib terminal annotation tool for SkillGuard's stratified labels.csv.

Supports two annotators (--annotator 1|2) and computes Cohen's kappa (--kappa).
Keys: m=malicious, r=risky, o=offensive-by-design, s=safe, skip=next, q=quit.
"""
import argparse
import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DEFAULT_CSV = ROOT / "labels.csv"

KEY_TO_LABEL = {
    "m": "malicious",
    "r": "risky",
    "o": "offensive-by-design",
    "s": "safe",
}
VALID_LABELS = tuple(KEY_TO_LABEL.values())


def cohen_kappa(pairs):
    """Compute Cohen's kappa for a list of (label_a, label_b) tuples."""
    n = len(pairs)
    if n == 0:
        return None
    cats = sorted({a for a, _ in pairs} | {b for _, b in pairs})
    agree = sum(1 for a, b in pairs if a == b)
    po = agree / n
    pe = sum(
        (sum(1 for a, _ in pairs if a == c) / n) * (sum(1 for _, b in pairs if b == c) / n)
        for c in cats
    )
    if pe >= 1.0:
        return 1.0 if po == 1.0 else 0.0
    return (po - pe) / (1.0 - pe)


def load_rows(csv_path: Path):
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        fieldnames = list(reader.fieldnames or [])
        rows = list(reader)
    return fieldnames, rows


def save_rows(csv_path: Path, fieldnames, rows):
    if "label_annotator2" not in fieldnames:
        fieldnames.append("label_annotator2")
    with csv_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in rows:
            writer.writerow({k: r.get(k, "") for k in fieldnames})


def read_excerpt(rel_path: str, max_lines: int = 25, max_chars: int = 1600) -> str:
    p = ROOT / rel_path / "SKILL.md"
    if not p.is_file():
        return f"[SKILL.md not found at {p}]"
    text = p.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()[:max_lines]
    out = "\n".join(lines)
    if len(out) > max_chars:
        out = out[:max_chars] + "\n... [truncated]"
    return out


def report_kappa(rows) -> int:
    pairs = [
        (r.get("label", "").strip(), r.get("label_annotator2", "").strip())
        for r in rows
        if r.get("label", "").strip() and r.get("label_annotator2", "").strip()
    ]
    if not pairs:
        print("No doubly-annotated rows yet (need both 'label' and 'label_annotator2').")
        return 0
    k = cohen_kappa(pairs)
    agree = sum(1 for a, b in pairs if a == b)
    bin_pairs = [(a == "malicious", b == "malicious") for a, b in pairs]
    kb = cohen_kappa(bin_pairs)
    print(f"Paired rows: {len(pairs)} | Raw agreement: {agree}/{len(pairs)} ({agree/len(pairs)*100:.1f}%)")
    print(f"Cohen's kappa (4-class): {k:.4f}")
    print(f"Cohen's kappa (malicious vs other): {kb:.4f}")
    return 0


def annotate(csv_path: Path, annotator: int, show_all: bool = False) -> int:
    fieldnames, rows = load_rows(csv_path)
    col = "label" if annotator == 1 else "label_annotator2"
    if col not in fieldnames:
        fieldnames.append(col)

    done = sum(1 for r in rows if r.get(col, "").strip())
    print(f"SkillGuard annotation | file={csv_path.name} | annotator={annotator} ({col}) | labelled={done}/{len(rows)}")
    print("Keys: [m] malicious  [r] risky  [o] offensive-by-design  [s] safe  [skip] next  [q] quit\n")

    for idx, row in enumerate(rows, start=1):
        cur = row.get(col, "").strip()
        if cur and not show_all:
            continue
        print("=" * 72)
        print(f"[{idx}/{len(rows)}] {row.get('id', '')}")
        print(f"Repo: {row.get('repo', '')} | Flagged: {row.get('flagged', '')} | Rules: {row.get('rules_fired', '') or 'none'}")
        if cur:
            print(f"Current label: {cur}")
        print("-" * 72)
        print(read_excerpt(row.get("path", "")))
        print("-" * 72)

        while True:
            try:
                raw = input("Label [m/r/o/s/skip/q] (add ';note' for note): ").strip()
            except (EOFError, KeyboardInterrupt):
                print("\nSaved and exiting.")
                save_rows(csv_path, fieldnames, rows)
                return 0
            if not raw or raw.lower() == "skip":
                break
            if raw.lower() == "q":
                save_rows(csv_path, fieldnames, rows)
                print("Saved and quit.")
                return 0
            parts = raw.split(";", 1)
            key = parts[0].strip().lower()
            if key in KEY_TO_LABEL:
                row[col] = KEY_TO_LABEL[key]
                if len(parts) == 2 and parts[1].strip():
                    existing = row.get("notes", "").strip()
                    note = f"a{annotator}:{parts[1].strip()}"
                    row["notes"] = f"{existing} | {note}" if existing else note
                save_rows(csv_path, fieldnames, rows)
                break
            print("Invalid key. Use m, r, o, s, skip, or q.")

    save_rows(csv_path, fieldnames, rows)
    print("\nFinished pass.")
    return report_kappa(rows)


def main() -> int:
    ap = argparse.ArgumentParser(description="Terminal annotation tool for SkillGuard labels.csv")
    ap.add_argument("--csv", type=Path, default=DEFAULT_CSV, help="Path to labels CSV")
    ap.add_argument("--annotator", type=int, choices=(1, 2), default=1, help="Annotator ID (1 or 2)")
    ap.add_argument("--all", action="store_true", help="Re-show already labelled rows")
    ap.add_argument("--kappa", action="store_true", help="Only report Cohen's kappa and exit")
    args = ap.parse_args()

    if not args.csv.is_file():
        print(f"CSV not found: {args.csv}", file=sys.stderr)
        return 1
    if args.kappa:
        _, rows = load_rows(args.csv)
        return report_kappa(rows)
    return annotate(args.csv, args.annotator, show_all=args.all)


if __name__ == "__main__":
    raise SystemExit(main())
