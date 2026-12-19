#!/usr/bin/env python3
"""Pure-stdlib rule-weight, threshold, and SkillTrust cutoff calibrator.

Fits category multipliers, malicious risk threshold, and SkillTrust A+/B/C cutoffs
on a stratified dev split (70%), then evaluates ONCE on the locked held-out test
split (30%), reporting before vs. after Precision, Recall, FPR, F1, and Wilson 95% CIs.

Supports:
1. Human-labelled public corpus (`labels.csv`) once >= 20 rows are filled.
2. Current labelled benchmark cases (`Core 30 + Hard 10` = 40 labelled cases) right now.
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


def load_labelled_dataset(csv_path: Path) -> tuple:
    """Load human-labelled rows from labels.csv if >= 20 exist; else load Core 30 + Hard 10."""
    if csv_path.exists():
        human_rows = []
        with csv_path.open("r", newline="", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                gt = normalize_label(r.get("label", ""))
                if gt is not None:
                    p = ROOT / r["path"]
                    if p.is_dir():
                        human_rows.append(_extract_case_features(p, gt, r["id"]))
        if len(human_rows) >= 20:
            return human_rows, "labels.csv (human-labelled public sample)"

    dataset = []
    for labels_file, cases_dir in (
        (ROOT / "benchmark" / "labels.json", ROOT / "benchmark" / "cases"),
        (ROOT / "benchmark" / "hard_labels.json", ROOT / "benchmark" / "hard_cases"),
    ):
        for item in json.loads(labels_file.read_text(encoding="utf-8")):
            dataset.append(_extract_case_features(cases_dir / item["case"], item["label"], item["case"]))
    return dataset, "Core 30 + Hard 10 (40 labelled cases; labels.csv still awaits human labels)"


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
    """Coordinate grid search on dev split only (penalizing FPR alongside F1)."""
    weights = {c: 1.0 for c in CATEGORIES}
    best_thresh = 25.0

    def objective(w, th):
        m = eval_params(dev, w, th)
        # Prefer high F1, low FPR, and minimal L1 deviation from 1.0 weights (regularization)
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

    # Derive calibrated SkillTrust cutoffs aligned to fitted malicious threshold
    trust_cutoffs = {
        "A+": int(max(85, round(100 - 0.4 * best_thresh))),
        "B": int(max(70, round(100 - best_thresh))),
        "C": int(max(45, round(100 - 2.0 * best_thresh))),
    }
    return weights, best_thresh, trust_cutoffs


def run_calibration(csv_path: Path = ROOT / "labels.csv", out_path: Path = ROOT / "ecosystem" / "calibration_report.json") -> dict:
    dataset, source_desc = load_labelled_dataset(csv_path)
    dev, test = stratified_split(dataset, dev_ratio=0.70, seed=20261219)

    default_weights = {c: 1.0 for c in CATEGORIES}
    default_thresh = 25.0
    default_cutoffs = {"A+": 90, "B": 75, "C": 50}

    before_dev = eval_params(dev, default_weights, default_thresh)
    before_test = eval_params(test, default_weights, default_thresh)

    fitted_weights, fitted_thresh, fitted_cutoffs = fit_on_dev(dev)
    after_dev = eval_params(dev, fitted_weights, fitted_thresh)
    after_test = eval_params(test, fitted_weights, fitted_thresh)

    report = {
        "source": source_desc,
        "public_sample_calibrated": "labels.csv (" in source_desc,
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
    parser = argparse.ArgumentParser(description="Fit SkillGuard weights and SkillTrust cutoffs on a dev/test split.")
    parser.add_argument("--csv", default=str(ROOT / "labels.csv"))
    parser.add_argument("--out", default=str(ROOT / "ecosystem" / "calibration_report.json"))
    args = parser.parse_args()

    rep = run_calibration(Path(args.csv).resolve(), Path(args.out).resolve())
    print(f"Calibration source: {rep['source']}")
    print(f"Split: dev={rep['split']['dev_n']} | held-out test={rep['split']['heldout_test_n']}")
    b_t = rep["before"]["heldout_test"]
    a_t = rep["after"]["heldout_test"]
    print(
        f"Held-out BEFORE (th={rep['before']['threshold']}): "
        f"P={b_t['precision']:.2%} R={b_t['recall']:.2%} FPR={b_t['fpr']:.2%} F1={b_t['f1']:.3f}"
    )
    print(
        f"Held-out AFTER  (th={rep['after']['threshold']}): "
        f"P={a_t['precision']:.2%} R={a_t['recall']:.2%} FPR={a_t['fpr']:.2%} F1={a_t['f1']:.3f}"
    )
    print("Fitted weights:", rep["after"]["weights"])
    print("Fitted SkillTrust cutoffs:", rep["after"]["skill_trust_cutoffs"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
