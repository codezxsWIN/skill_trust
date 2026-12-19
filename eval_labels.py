#!/usr/bin/env python3
"""Evaluate human-filled labels in labels.csv with Wilson 95% CIs and stratum weights.

Accepted values in `label` column (case-insensitive):
- Malicious / risky ground truth: malicious, unsafe, risky, offensive, 1, true, pos
- Safe / benign ground truth:     safe, benign, clean, 0, false, neg
Blank rows are skipped cleanly until filled by the human reviewer.
"""
import argparse
import csv
import json
import math
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DEFAULT_CSV = ROOT / "labels.csv"
DEFAULT_META = ROOT / "ecosystem" / "corpus" / "sample_150_meta.json"

POS_LABELS = {"malicious", "unsafe", "risky", "offensive", "1", "true", "pos", "positive"}
NEG_LABELS = {"safe", "benign", "clean", "0", "false", "neg", "negative"}


def wilson_ci(successes: int, total: int, z: float = 1.959964) -> list:
    if total <= 0:
        return [0.0, 0.0]
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return [round(max(0.0, center - margin), 4), round(min(1.0, center + margin), 4)]


def normalize_label(raw: str):
    val = (raw or "").strip().lower()
    if not val:
        return None
    if val in POS_LABELS:
        return "malicious"
    if val in NEG_LABELS:
        return "safe"
    raise ValueError(f"Unrecognized label {raw!r}; expected 'malicious' or 'safe'.")


def evaluate_csv(csv_path: Path, meta_path: Path = DEFAULT_META) -> dict:
    rows = []
    with csv_path.open("r", newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for r in reader:
            rows.append(r)

    labelled = []
    for r in rows:
        gt = normalize_label(r.get("label", ""))
        if gt is None:
            continue
        pred = "malicious" if str(r.get("flagged", "")).strip().lower() in {"true", "1", "yes"} else "safe"
        labelled.append({**r, "gt": gt, "pred": pred})

    total_rows = len(rows)
    n_lab = len(labelled)
    if n_lab == 0:
        return {
            "status": "awaiting_human_labels",
            "csv": str(csv_path),
            "total_rows": total_rows,
            "labelled_rows": 0,
            "message": "0 rows have human labels yet. Fill the 'label' column with 'malicious' or 'safe' and re-run.",
        }

    def compute_metrics(subset: list) -> dict:
        tp = sum(1 for x in subset if x["gt"] == "malicious" and x["pred"] == "malicious")
        fp = sum(1 for x in subset if x["gt"] == "safe" and x["pred"] == "malicious")
        fn = sum(1 for x in subset if x["gt"] == "malicious" and x["pred"] == "safe")
        tn = sum(1 for x in subset if x["gt"] == "safe" and x["pred"] == "safe")
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        return {
            "n": len(subset),
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(prec, 4),
            "precision_ci95": wilson_ci(tp, tp + fp),
            "recall": round(rec, 4),
            "recall_ci95": wilson_ci(tp, tp + fn),
            "fpr": round(fpr, 4),
            "fpr_ci95": wilson_ci(fp, fp + tn),
            "f1": round(f1, 4),
        }

    overall = compute_metrics(labelled)
    general_only = compute_metrics([x for x in labelled if x.get("repo") != "SnailSploit/claude-red"])

    # Inverse-probability Horvitz-Thompson weighted estimate if stratum metadata exists
    weighted = None
    if meta_path.exists():
        weights = json.loads(meta_path.read_text(encoding="utf-8")).get("stratum_weights", {})
        w_tp = w_fp = w_fn = w_tn = 0.0
        for x in labelled:
            key = f"{x['repo']}|{'flagged' if x['pred'] == 'malicious' else 'unflagged'}"
            w = float(weights.get(key, {}).get("weight", 1.0) or 1.0)
            if x["gt"] == "malicious" and x["pred"] == "malicious":
                w_tp += w
            elif x["gt"] == "safe" and x["pred"] == "malicious":
                w_fp += w
            elif x["gt"] == "malicious" and x["pred"] == "safe":
                w_fn += w
            else:
                w_tn += w
        weighted = {
            "precision": round(w_tp / (w_tp + w_fp), 4) if (w_tp + w_fp) else 0.0,
            "recall": round(w_tp / (w_tp + w_fn), 4) if (w_tp + w_fn) else 0.0,
            "fpr": round(w_fp / (w_fp + w_tn), 4) if (w_fp + w_tn) else 0.0,
        }

    return {
        "status": "ok",
        "csv": str(csv_path),
        "total_rows": total_rows,
        "labelled_rows": n_lab,
        "unweighted": overall,
        "general_repos_only": general_only,
        "horvitz_thompson_weighted": weighted,
    }


def main():
    parser = argparse.ArgumentParser(description="Compute precision, recall, FPR, and Wilson 95% CIs from labels.csv.")
    parser.add_argument("--csv", default=str(DEFAULT_CSV))
    parser.add_argument("--meta", default=str(DEFAULT_META))
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    res = evaluate_csv(Path(args.csv).resolve(), Path(args.meta).resolve())
    if args.json:
        print(json.dumps(res, indent=2))
        return 0

    if res["status"] != "ok":
        print(f"Labels file: {res['csv']} ({res['labelled_rows']}/{res['total_rows']} labelled)")
        print(res["message"])
        return 0

    u = res["unweighted"]
    print(f"=== Evaluated {res['labelled_rows']}/{res['total_rows']} human-labelled skills ===")
    print(f"TP={u['tp']} FP={u['fp']} FN={u['fn']} TN={u['tn']}")
    print(f"Precision: {u['precision']:.2%} (95% CI {u['precision_ci95'][0]:.1%}–{u['precision_ci95'][1]:.1%})")
    print(f"Recall   : {u['recall']:.2%} (95% CI {u['recall_ci95'][0]:.1%}–{u['recall_ci95'][1]:.1%})")
    print(f"FPR      : {u['fpr']:.2%} (95% CI {u['fpr_ci95'][0]:.1%}–{u['fpr_ci95'][1]:.1%})  F1={u['f1']:.3f}")
    if res["horvitz_thompson_weighted"]:
        w = res["horvitz_thompson_weighted"]
        print(f"Stratum-weighted estimate: Precision={w['precision']:.2%} Recall={w['recall']:.2%} FPR={w['fpr']:.2%}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
