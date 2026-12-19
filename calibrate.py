#!/usr/bin/env python3
"""Pure-stdlib rule-weight, threshold, and SkillTrust cutoff calibrator.

Enforces a hard >= 100 human-label gate on `labels.csv` before computing or
emitting held-out test metrics. Below 100 human labels, `calibration_report.json`
is explicitly marked `status = "smoke test only"` with `heldout_test = null`,
and Core 30 / Hard 10 (development set) are never reported as held-out evaluation.
"""
import argparse
import csv
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from eval_labels import normalize_label, wilson_ci  # noqa: E402
from skillguard import scan_folder  # noqa: E402

MIN_HUMAN_LABELS = 100

CATEGORIES = [
    "prompt-injection",
    "credential-access",
    "unsafe-shell",
    "network",
    "obfuscation",
    "permissions",
]


def _extract_case_features(folder: Path, label: str, case_id: str) -> dict:
    res = scan_folder(folder)
    seen = set()
    cat_pts = {c: 0 for c in CATEGORIES}
    for f in res["findings"]:
        key = (f["file"], f["category"], f["why"])
        if key not in seen and f["category"] in cat_pts:
            seen.add(key)
            cat_pts[f["category"]] += int(f["points"])
    return {
        "id": case_id,
        "label": label,
        "raw_score": res["risk_score"],
        "cat_pts": cat_pts,
    }


def load_human_labelled_rows(csv_path: Path) -> list:
    if not csv_path.exists():
        return []
    human_rows = []
    with csv_path.open("r", newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            gt = normalize_label(r.get("label", ""))
            if gt is not None:
                p = ROOT / r["path"]
                if p.is_dir():
                    human_rows.append(_extract_case_features(p, gt, r["id"]))
                elif "cat_pts_json" in r:
                    human_rows.append({
                        "id": r["id"],
                        "label": gt,
                        "raw_score": int(r.get("raw_score", 0)),
                        "cat_pts": json.loads(r["cat_pts_json"]),
                    })
    return human_rows


def load_dev_smoke_cases() -> list:
    dataset = []
    for labels_file, cases_dir in (
        (ROOT / "benchmark" / "labels.json", ROOT / "benchmark" / "cases"),
        (ROOT / "benchmark" / "hard_labels.json", ROOT / "benchmark" / "hard_cases"),
    ):
        for item in json.loads(labels_file.read_text(encoding="utf-8")):
            dataset.append(_extract_case_features(cases_dir / item["case"], item["label"], item["case"]))
    return dataset


def stratified_split(dataset: list, dev_ratio: float = 0.70, seed: int = 20261219) -> tuple:
    rng = random.Random(seed)
    pos = [d for d in dataset if d["label"] == "malicious"]
    neg = [d for d in dataset if d["label"] == "safe"]
    rng.shuffle(pos)
    rng.shuffle(neg)
    pos_cut = max(1, int(round(len(pos) * dev_ratio)))
    neg_cut = max(1, int(round(len(neg) * dev_ratio)))
    dev = pos[:pos_cut] + neg[:neg_cut]
    test = pos[pos_cut:] + neg[neg_cut:]
    return dev, test


def score_item(item: dict, weights: dict) -> float:
    total = sum(item["cat_pts"][c] * weights.get(c, 1.0) for c in CATEGORIES)
    return min(100.0, round(total, 2))


def eval_params(items: list, weights: dict, threshold: float) -> dict:
    tp = fp = fn = tn = 0
    for it in items:
        s = score_item(it, weights)
        pred = "malicious" if s >= threshold else "safe"
        if it["label"] == "malicious" and pred == "malicious":
            tp += 1
        elif it["label"] == "safe" and pred == "malicious":
            fp += 1
        elif it["label"] == "malicious" and pred == "safe":
            fn += 1
        else:
            tn += 1
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    return {
        "n": len(items),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(prec, 4),
        "precision_ci95": wilson_ci(tp, tp + fp),
        "recall": round(rec, 4),
        "recall_ci95": wilson_ci(tp, tp + fn),
        "fpr": round(fpr, 4),
        "fpr_ci95": wilson_ci(fp, fp + tn),
        "f1": round(f1, 4),
    }


def fit_on_dev(dev: list) -> tuple:
    weights = {c: 1.0 for c in CATEGORIES}
    best_thresh = 25.0

    def objective(w, th):
        m = eval_params(dev, w, th)
        reg = 0.005 * sum(abs(w[c] - 1.0) for c in CATEGORIES)
        return m["f1"] - 0.15 * m["fpr"] - reg

    best_obj = objective(weights, best_thresh)
    grid = [0.6, 0.8, 1.0, 1.2, 1.4]
    thresholds = [15.0, 20.0, 25.0, 30.0, 35.0, 40.0]

    for _ in range(2):
        for cat in CATEGORIES:
            cur_best_w = weights[cat]
            for cand in grid:
                trial = {**weights, cat: cand}
                for th in thresholds:
                    val = objective(trial, th)
                    if val > best_obj + 1e-6:
                        best_obj = val
                        cur_best_w = cand
                        best_thresh = th
            weights[cat] = cur_best_w

    for th in thresholds:
        val = objective(weights, th)
        if val > best_obj + 1e-6:
            best_obj = val
            best_thresh = th

    trust_cutoffs = {
        "A+": int(max(85, round(100 - 0.4 * best_thresh))),
        "B": int(max(70, round(100 - best_thresh))),
        "C": int(max(45, round(100 - 2.0 * best_thresh))),
    }
    return weights, best_thresh, trust_cutoffs


def run_calibration(
    csv_path: Path = ROOT / "labels.csv",
    out_path: Path = ROOT / "ecosystem" / "calibration_report.json",
    min_human_labels: int = MIN_HUMAN_LABELS,
) -> dict:
    default_weights = {c: 1.0 for c in CATEGORIES}
    default_thresh = 25.0
    default_cutoffs = {"A+": 90, "B": 75, "C": 50}

    human_rows = load_human_labelled_rows(csv_path)
    if len(human_rows) < min_human_labels:
        smoke_cases = load_dev_smoke_cases()
        smoke_fit_w, smoke_fit_th, smoke_fit_cutoffs = fit_on_dev(smoke_cases)
        report = {
            "status": "smoke test only",
            "heldout_metrics_refused": True,
            "min_human_labels_required": min_human_labels,
            "human_labels_found": len(human_rows),
            "source": (
                "SMOKE TEST ONLY on Core 30 + Hard 10 (development set, 40 self-authored cases). "
                f"Held-out metrics refused: {len(human_rows)}/{min_human_labels} required human labels in labels.csv."
            ),
            "public_sample_calibrated": False,
            "split": {"dev_n": len(smoke_cases), "heldout_test_n": 0, "seed": 20261219},
            "before": {
                "weights": default_weights,
                "threshold": default_thresh,
                "skill_trust_cutoffs": default_cutoffs,
                "dev": eval_params(smoke_cases, default_weights, default_thresh),
                "heldout_test": None,
            },
            "after": {
                "weights": smoke_fit_w,
                "threshold": smoke_fit_th,
                "skill_trust_cutoffs": smoke_fit_cutoffs,
                "dev": eval_params(smoke_cases, smoke_fit_w, smoke_fit_th),
                "heldout_test": None,
            },
        }
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        return report

    dev, test = stratified_split(human_rows, dev_ratio=0.70, seed=20261219)
    before_dev = eval_params(dev, default_weights, default_thresh)
    before_test = eval_params(test, default_weights, default_thresh)

    fitted_weights, fitted_thresh, fitted_cutoffs = fit_on_dev(dev)
    after_dev = eval_params(dev, fitted_weights, fitted_thresh)
    after_test = eval_params(test, fitted_weights, fitted_thresh)

    report = {
        "status": "calibrated",
        "heldout_metrics_refused": False,
        "min_human_labels_required": min_human_labels,
        "human_labels_found": len(human_rows),
        "source": f"labels.csv ({len(human_rows)} human-labelled public skills)",
        "public_sample_calibrated": True,
        "split": {"dev_n": len(dev), "heldout_test_n": len(test), "seed": 20261219},
        "before": {
            "weights": default_weights,
            "threshold": default_thresh,
            "skill_trust_cutoffs": default_cutoffs,
            "dev": before_dev,
            "heldout_test": before_test,
        },
        "after": {
            "weights": fitted_weights,
            "threshold": fitted_thresh,
            "skill_trust_cutoffs": fitted_cutoffs,
            "dev": after_dev,
            "heldout_test": after_test,
        },
    }
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description="Fit SkillGuard weights and SkillTrust cutoffs (>=100 human labels required for held-out metrics).")
    parser.add_argument("--csv", default=str(ROOT / "labels.csv"))
    parser.add_argument("--out", default=str(ROOT / "ecosystem" / "calibration_report.json"))
    parser.add_argument("--min-labels", type=int, default=MIN_HUMAN_LABELS)
    parser.add_argument("--allow-smoke-test", action="store_true", help="Exit 0 after writing smoke-test report when <100 labels exist")
    args = parser.parse_args()

    rep = run_calibration(Path(args.csv).resolve(), Path(args.out).resolve(), min_human_labels=args.min_labels)
    print(f"Status: {rep['status']} ({rep['human_labels_found']}/{rep['min_human_labels_required']} human labels)")
    print(f"Source: {rep['source']}")
    if rep["heldout_metrics_refused"]:
        print("REFUSED held-out test metrics: populate >= 100 human labels in labels.csv first.", file=sys.stderr)
        return 0 if args.allow_smoke_test else 2

    b_t = rep["before"]["heldout_test"]
    a_t = rep["after"]["heldout_test"]
    print(f"Held-out BEFORE (th={rep['before']['threshold']}): P={b_t['precision']:.2%} R={b_t['recall']:.2%} FPR={b_t['fpr']:.2%} F1={b_t['f1']:.3f}")
    print(f"Held-out AFTER  (th={rep['after']['threshold']}): P={a_t['precision']:.2%} R={a_t['recall']:.2%} FPR={a_t['fpr']:.2%} F1={a_t['f1']:.3f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
