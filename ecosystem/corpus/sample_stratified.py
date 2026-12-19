#!/usr/bin/env python3
"""Draw a reproducible stratified random sample of 150 skills from the 1,121-skill corpus.

Constraints satisfied:
- Sample size N = 150.
- Hard cap of 30% (max 45 skills) from any single repository.
- Guaranteed inclusion of all 6 rule categories (prompt-injection, credential-access,
  unsafe-shell, network, obfuscation, permissions) plus unflagged skills.
- Writes labels.csv with columns: id,repo,path,flagged,rules_fired,label,notes (label blank).
"""
import argparse
import csv
import json
import random
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CORPUS_JSON = Path(__file__).resolve().parent / "corpus_results.json"
DEFAULT_OUT_CSV = ROOT / "labels.csv"
META_JSON = Path(__file__).resolve().parent / "sample_150_meta.json"

ALL_CATEGORIES = [
    "prompt-injection",
    "credential-access",
    "unsafe-shell",
    "network",
    "obfuscation",
    "permissions",
]


def draw_stratified_sample(
    skills: list,
    sample_size: int = 150,
    max_repo_share: float = 0.30,
    seed: int = 20261219,
) -> tuple:
    rng = random.Random(seed)
    repo_cap = int(sample_size * max_repo_share)  # 45 for N=150

    pool = list(skills)
    rng.shuffle(pool)

    selected = []
    selected_ids = set()
    repo_counts = Counter()

    def can_take(item):
        return item["id"] not in selected_ids and repo_counts[item["repo"]] < repo_cap

    def take(item, reason):
        selected.append((item, reason))
        selected_ids.add(item["id"])
        repo_counts[item["repo"]] += 1

    # Pass 1: Ensure every rule category has at least 4 representatives (or all available if < 4)
    for cat in ALL_CATEGORIES:
        cat_candidates = [s for s in pool if cat in (s.get("categories") or []) and can_take(s)]
        for item in cat_candidates[:6]:
            if len(selected) < sample_size and can_take(item):
                take(item, f"category:{cat}")

    # Pass 2: Ensure every verified repository gets representation (up to 6 flagged + 6 unflagged)
    by_repo = defaultdict(list)
    for s in pool:
        by_repo[s["repo"]].append(s)

    for repo in sorted(by_repo):
        flagged_r = [s for s in by_repo[repo] if s["risk_score"] >= 25 and can_take(s)]
        clean_r = [s for s in by_repo[repo] if s["risk_score"] < 25 and can_take(s)]
        for item in flagged_r[:5]:
            if len(selected) < sample_size and can_take(item):
                take(item, f"repo-flagged:{repo}")
        for item in clean_r[:6]:
            if len(selected) < sample_size and can_take(item):
                take(item, f"repo-unflagged:{repo}")

    # Pass 3: Balance remaining slots across remaining flagged and unflagged skills under the 30% repo cap
    remaining_flagged = [s for s in pool if s["risk_score"] >= 25 and can_take(s)]
    remaining_clean = [s for s in pool if s["risk_score"] < 25 and can_take(s)]

    # Include up to 25 more flagged if available so recall/precision CIs are tight, then fill with clean
    for item in remaining_flagged:
        if len(selected) >= min(sample_size, len(selected) + 25):
            break
        if can_take(item):
            take(item, "stratified-flagged")

    for item in remaining_clean + remaining_flagged:
        if len(selected) >= sample_size:
            break
        if can_take(item):
            take(item, "stratified-fill")

    # Sort deterministically by id so labels.csv diffs cleanly
    selected.sort(key=lambda pair: pair[0]["id"])

    # Compute population vs sample stratum sizes for inverse-probability weighting
    pop_strata = Counter((s["repo"], s["risk_score"] >= 25) for s in skills)
    samp_strata = Counter((s["repo"], s["risk_score"] >= 25) for s, _ in selected)
    weights = {
        f"{repo}|{'flagged' if fl else 'unflagged'}": {
            "population": pop_n,
            "sampled": samp_strata.get((repo, fl), 0),
            "weight": round(pop_n / samp_strata[(repo, fl)], 4) if samp_strata.get((repo, fl)) else 0.0,
        }
        for (repo, fl), pop_n in sorted(pop_strata.items())
    }

    cat_cov = {
        cat: sum(1 for s, _ in selected if cat in (s.get("categories") or []))
        for cat in ALL_CATEGORIES
    }
    meta = {
        "seed": seed,
        "sample_size": len(selected),
        "population_size": len(skills),
        "max_repo_share_cap": max_repo_share,
        "max_repo_count_cap": repo_cap,
        "repo_counts": dict(sorted(repo_counts.items())),
        "flagged_in_sample": sum(1 for s, _ in selected if s["risk_score"] >= 25),
        "unflagged_in_sample": sum(1 for s, _ in selected if s["risk_score"] < 25),
        "category_coverage": cat_cov,
        "stratum_weights": weights,
    }
    return [s for s, _ in selected], meta


def write_labels_csv(sample: list, out_csv: Path = DEFAULT_OUT_CSV):
    with out_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["id", "repo", "path", "flagged", "rules_fired", "label", "notes"])
        for s in sample:
            flagged_bool = "true" if s["risk_score"] >= 25 else "false"
            rules_str = ";".join(s.get("rules") or [])
            writer.writerow([s["id"], s["repo"], s["path"], flagged_bool, rules_str, "", ""])


def main():
    parser = argparse.ArgumentParser(description="Generate stratified 150-skill sample in labels.csv.")
    parser.add_argument("--corpus", default=str(CORPUS_JSON))
    parser.add_argument("--out", default=str(DEFAULT_OUT_CSV))
    parser.add_argument("--size", type=int, default=150)
    parser.add_argument("--seed", type=int, default=20261219)
    args = parser.parse_args()

    corpus = json.loads(Path(args.corpus).read_text(encoding="utf-8"))
    sample, meta = draw_stratified_sample(corpus["skills"], sample_size=args.size, seed=args.seed)
    out_csv = Path(args.out).resolve()
    write_labels_csv(sample, out_csv)
    META_JSON.write_text(json.dumps(meta, indent=2), encoding="utf-8")

    print(f"Wrote {len(sample)} stratified skills -> {out_csv}")
    print(f"Max repo cap: {meta['max_repo_count_cap']} (30%) | Observed max: {max(meta['repo_counts'].values())}")
    print("Repo counts:", meta["repo_counts"])
    print("Flagged vs unflagged:", meta["flagged_in_sample"], "/", meta["unflagged_in_sample"])
    print("Category coverage:", meta["category_coverage"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
