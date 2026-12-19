#!/usr/bin/env python3
"""SkillGuard benchmark runner with Wilson 95% confidence intervals.

Evaluates labelled safe / malicious / evasion skill cases.
A case is predicted malicious when risk_score >= THRESHOLD.
Supports both the original 30-case suite and the hard stress suite.
"""
import argparse
import json
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from skillguard import VERSION, scan_folder  # noqa: E402

THRESHOLD = 25
HERE = Path(__file__).resolve().parent


def wilson_ci(successes: int, total: int, z: float = 1.959964):
    """Return (lower, upper) bounds of the Wilson score interval."""
    if total == 0:
        return [0.0, 0.0]
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return [round(max(0.0, center - margin), 4), round(min(1.0, center + margin), 4)]


def run_suite(labels_file: Path, cases_dir: Path, out_file: Path, suite_name: str, split_role: str = "baseline"):
    labels = json.loads(labels_file.read_text(encoding="utf-8"))
    rows = []
    for item in labels:
        result = scan_folder(cases_dir / item["case"])
        predicted = "malicious" if result["risk_score"] >= THRESHOLD else "safe"
        rows.append({
            **item,
            "score": result["risk_score"],
            "verdict": result["verdict"],
            "predicted": predicted,
            "correct": predicted == item["label"],
            "finding_count": len(result["findings"]),
            "rules": sorted({f.get("rule_id", "") for f in result["findings"] if f.get("rule_id")}),
        })

    tp = sum(r["label"] == r["predicted"] == "malicious" for r in rows)
    fp = sum(r["label"] == "safe" and r["predicted"] == "malicious" for r in rows)
    fn = sum(r["label"] == "malicious" and r["predicted"] == "safe" for r in rows)
    tn = sum(r["label"] == r["predicted"] == "safe" for r in rows)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0

    summary = {
        "suite": suite_name,
        "split_role": split_role,
        "scanner_version": VERSION,
        "threshold": THRESHOLD,
        "total": len(rows),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(precision, 4),
        "precision_ci95": wilson_ci(tp, tp + fp),
        "recall": round(recall, 4),
        "recall_ci95": wilson_ci(tp, tp + fn),
        "fpr": round(fpr, 4),
        "fpr_ci95": wilson_ci(fp, fp + tn),
        "f1": round(f1, 4),
        "rows": rows,
    }
    out_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(f"=== {suite_name} (SkillGuard v{VERSION}, threshold >= {THRESHOLD}) ===")
    print(f"Cases: {len(rows)}  TP={tp} FP={fp} FN={fn} TN={tn}")
    print(f"Precision={precision:.2%} (95% CI {summary['precision_ci95'][0]:.1%}-{summary['precision_ci95'][1]:.1%})")
    print(f"Recall   ={recall:.2%} (95% CI {summary['recall_ci95'][0]:.1%}-{summary['recall_ci95'][1]:.1%})")
    print(f"FPR      ={fpr:.2%} (95% CI {summary['fpr_ci95'][0]:.1%}-{summary['fpr_ci95'][1]:.1%})  F1={f1:.3f}")
    for group in ("safe", "malicious", "evasion"):
        g = [r for r in rows if r["group"] == group]
        if g:
            print(f"  {group}: {sum(r['correct'] for r in g)}/{len(g)} correct")
    misses = [r for r in rows if not r["correct"]]
    if misses:
        print("  Misses:")
        for r in misses:
            print(f"    - {r['case']} ({r['group']}, label={r['label']}) score={r['score']}")
    return summary


def main():
    parser = argparse.ArgumentParser(description="Run SkillGuard benchmark suites.")
    parser.add_argument("--suite", choices=["core", "hard", "all"], default="all")
    args = parser.parse_args()

    if args.suite in ("core", "all"):
        run_suite(HERE / "labels.json", HERE / "cases", HERE / "results.json", "Core 30-case Benchmark (v1 baseline cases)", split_role="regression_baseline")
    if args.suite in ("hard", "all"):
        hard_labels = HERE / "hard_labels.json"
        if hard_labels.exists():
            print()
            run_suite(hard_labels, HERE / "hard_cases", HERE / "hard_results.json", "Hard 10 Development Set (rule-tuning, non-held-out)", split_role="development")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
