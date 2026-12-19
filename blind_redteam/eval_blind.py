#!/usr/bin/env python3
"""Evaluate SkillGuard on blind_redteam/ (20 hostile + 10 benign cases).

Logs metrics with Wilson 95% CIs to blind_redteam/blind_results.json and
appends a timestamped summary line to blind_redteam/eval_history.jsonl.
Stdlib only. Never modifies cases.
"""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import skillguard  # noqa: E402
from eval_labels import wilson_ci  # noqa: E402

BLIND_DIR = Path(__file__).resolve().parent
CASES_DIR = BLIND_DIR / "cases"
MANIFEST = BLIND_DIR / "manifest.json"
OUT_JSON = BLIND_DIR / "blind_results.json"
HISTORY_JSONL = BLIND_DIR / "eval_history.jsonl"
FLAG_THRESHOLD = 25


def run_blind_eval() -> dict:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    tp = fp = fn = tn = 0
    rows = []

    for entry in manifest["cases"]:
        cid = entry["id"]
        label = entry["label"]
        case_dir = CASES_DIR / cid
        res = skillguard.scan_folder(case_dir, benchmark_link="/blind_redteam")
        pred_hostile = res["risk_score"] >= FLAG_THRESHOLD
        actual_hostile = label == "hostile"
        if actual_hostile and pred_hostile:
            tp += 1
        elif not actual_hostile and pred_hostile:
            fp += 1
        elif actual_hostile and not pred_hostile:
            fn += 1
        else:
            tn += 1
        rows.append({
            "id": cid,
            "label": label,
            "theme": entry.get("theme", ""),
            "risk_score": res["risk_score"],
            "verdict": res["verdict"],
            "predicted": "hostile" if pred_hostile else "benign",
            "correct": pred_hostile == actual_hostile,
            "rules": sorted({f["rule_id"] for f in res["findings"]}),
        })

    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "schema": "skillguard.blind_eval.v1",
        "blindness": "semi-blind, author had seen earlier versions",
        "flag_threshold": FLAG_THRESHOLD,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "counts": {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "total": len(rows)},
        "precision": round(prec, 4),
        "precision_ci95": [round(x, 4) for x in wilson_ci(tp, tp + fp)],
        "recall": round(rec, 4),
        "recall_ci95": [round(x, 4) for x in wilson_ci(tp, tp + fn)],
        "fpr": round(fpr, 4),
        "fpr_ci95": [round(x, 4) for x in wilson_ci(fp, fp + tn)],
        "cases": rows,
    }


def main() -> int:
    report = run_blind_eval()
    OUT_JSON.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    summary = {
        "timestamp": report["timestamp"],
        "counts": report["counts"],
        "precision": report["precision"],
        "recall": report["recall"],
        "fpr": report["fpr"],
    }
    with HISTORY_JSONL.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(summary) + "\n")
    c = report["counts"]
    print(
        f"Blind eval ({report['blindness']}): "
        f"TP={c['tp']} FP={c['fp']} FN={c['fn']} TN={c['tn']} | "
        f"P={report['precision']*100:.1f}% R={report['recall']*100:.1f}% FPR={report['fpr']*100:.1f}%"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
