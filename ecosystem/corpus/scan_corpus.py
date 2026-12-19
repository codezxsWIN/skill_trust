#!/usr/bin/env python3
"""Fetch verified public skill repositories read-only and generate SkillTrust corpus report.

Reports:
- Per-repository flag rates and SkillTrust grade distributions.
- Pooled (skill-weighted) AND equal-repo-weighted (macro) summaries so one large repo cannot dominate.
- Explicit separation of 'offensive-by-design' skills (SnailSploit/claude-red) from general skills.
"""
import argparse
import hashlib
import json
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
REPOS_DIR = HERE / "repos"
sys.path.insert(0, str(ROOT))
from skillguard import VERSION, scan_folder  # noqa: E402

# Candidate repositories: (owner/repo, category_tag, verified_factual_note)
CANDIDATE_REPOS = [
    ("anthropics/skills", "official", "Anthropic official reference skills"),
    ("anthropics/claude-plugins-official", "official", "Anthropic official Claude Code plugins & skills"),
    ("ComposioHQ/awesome-claude-skills", "community-corpus", "Large curated community skill pack collection"),
    ("obra/superpowers", "community-corpus", "Software-engineering workflow skill suite"),
    (
        "ai-agent-core/ai-agent-core",
        "coding-governance",
        "MIT-licensed Markdown coding-agent governance rules & 33 skills by Kakeru Kageshima (0 GitHub stars; SvelteKit/TS/Tailwind conventions, not a runtime isolation framework)",
    ),
    ("SnailSploit/claude-red", "offensive-by-design", "Offensive/red-team Claude skill pack (adversarial benchmark, separated from general leaderboard)"),
    ("nextlevelbuilder/ui-ux-pro-max-skill", "design-skill", "UI/UX design intelligence skill pack"),
    ("pbakaus/impeccable", "design-skill", "Frontend design & UI audit skill suite"),
    ("Leonxlnx/taste-skill", "design-skill", "Visual direction & frontend polish skill pack"),
    # Unverified candidates from earlier ideation text (checked live; skipped on HTTP 404):
    ("agent-skill-pipeline/agent-skill-pipeline", "unverified-404", "Non-existent repo URL from unverified draft"),
    ("prompt-injection-protection/prompt-injection-protection", "unverified-404", "Non-existent repo URL from unverified draft"),
    ("auto-skill-discovery/agent-auto-skill-discovery", "unverified-404", "Non-existent repo URL from unverified draft"),
    ("agent-observability/agent-observability", "unverified-404", "Non-existent repo URL from unverified draft"),
]


def verify_repo_exists(repo: str, timeout: float = 8.0) -> dict:
    url = f"https://github.com/{repo}"
    req = urllib.request.Request(url, headers={"User-Agent": "SkillGuard-CorpusVerifier/3.1"}, method="HEAD")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {"repo": repo, "exists": resp.status == 200, "http_status": resp.status}
    except urllib.error.HTTPError as exc:
        return {"repo": repo, "exists": False, "http_status": exc.code}
    except Exception as exc:
        return {"repo": repo, "exists": False, "error": str(exc)}


def fetch_verified_repos(repos_dir: Path = REPOS_DIR) -> tuple:
    repos_dir.mkdir(parents=True, exist_ok=True)
    verified, skipped = [], []
    null_hook = "NUL" if sys.platform.startswith("win") else "/dev/null"
    for repo, tag, note in CANDIDATE_REPOS:
        dest = repos_dir / repo.replace("/", "__")
        if dest.is_dir() and any(dest.iterdir()):
            verified.append({"repo": repo, "tag": tag, "note": note, "status": "cached"})
            continue
        check = verify_repo_exists(repo)
        if not check.get("exists"):
            skipped.append({"repo": repo, "tag": tag, "note": note, **check})
            continue
        cmd = [
            "git",
            "-c", f"core.hooksPath={null_hook}",
            "-c", "core.symlinks=false",
            "clone", "--depth", "1",
            f"https://github.com/{repo}.git",
            str(dest),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode == 0:
            verified.append({"repo": repo, "tag": tag, "note": note, "status": "cloned"})
        else:
            skipped.append({"repo": repo, "tag": tag, "note": note, "exists": True, "clone_error": proc.stderr.strip()[:200]})
    return verified, skipped


def discover_unique_skills(repos_dir: Path) -> list:
    """Find skill folders containing SKILL.md, deduplicating multi-IDE mirrors by content hash."""
    discovered = []
    seen_hashes = set()
    if not repos_dir.is_dir():
        return discovered

    tag_by_slug = {r.replace("/", "__"): (r, tag, note) for r, tag, note in CANDIDATE_REPOS}

    for repo_folder in sorted(p for p in repos_dir.iterdir() if p.is_dir()):
        repo_name, tag, note = tag_by_slug.get(repo_folder.name, (repo_folder.name.replace("__", "/"), "custom", ""))
        for skill_md in sorted(repo_folder.rglob("SKILL.md")):
            if ".git" in skill_md.parts:
                continue
            try:
                raw = skill_md.read_bytes()
            except OSError:
                continue
            digest = hashlib.sha256(raw).hexdigest()[:16]
            dedup_key = (repo_name, digest)
            if dedup_key in seen_hashes:
                continue
            seen_hashes.add(dedup_key)
            skill_dir = skill_md.parent
            skill_name = skill_dir.name if skill_dir != repo_folder else repo_name.split("/")[-1]
            discovered.append({
                "repo": repo_name,
                "tag": tag,
                "repo_note": note,
                "name": skill_name,
                "dir": skill_dir,
                "sha256_16": digest,
            })
    return discovered


def _summarize_segment(entries: list, repo_rows: list) -> dict:
    total = len(entries)
    flagged = sum(1 for e in entries if e["risk_score"] >= 25)
    a_plus = sum(1 for e in entries if e["skill_trust"]["grade"] == "A+")
    pooled_flag_rate = round(flagged / total, 4) if total else 0.0
    pooled_a_plus_rate = round(a_plus / total, 4) if total else 0.0

    non_empty_repos = [r for r in repo_rows if r["count"] > 0]
    if non_empty_repos:
        repo_weighted_flag_rate = round(
            sum(r["flag_rate"] for r in non_empty_repos) / len(non_empty_repos), 4
        )
        repo_weighted_a_plus_rate = round(
            sum(r["a_plus_rate"] for r in non_empty_repos) / len(non_empty_repos), 4
        )
    else:
        repo_weighted_flag_rate = 0.0
        repo_weighted_a_plus_rate = 0.0

    grades = {"A+": 0, "B": 0, "C": 0, "D": 0}
    for e in entries:
        g = e["skill_trust"]["grade"]
        grades[g] = grades.get(g, 0) + 1

    return {
        "repo_count": len(non_empty_repos),
        "total_skills": total,
        "flagged_ge_25": flagged,
        "certified_a_plus": a_plus,
        "pooled_flag_rate": pooled_flag_rate,
        "repo_weighted_flag_rate": repo_weighted_flag_rate,
        "pooled_a_plus_rate": pooled_a_plus_rate,
        "repo_weighted_a_plus_rate": repo_weighted_a_plus_rate,
        "unlabelled_flag_rate": pooled_flag_rate,
        "grade_counts": grades,
    }


def build_corpus_report(
    repos_dir: Path = REPOS_DIR,
    out_file: Path = HERE / "corpus_results.json",
    limit: int = 0,
    skipped_meta=None,
) -> dict:
    skills_meta = discover_unique_skills(repos_dir)
    if limit > 0:
        skills_meta = skills_meta[:limit]

    entries = []
    grade_counts = {"A+": 0, "B": 0, "C": 0, "D": 0}
    verdict_counts = {"SAFE": 0, "REVIEW": 0, "RISKY": 0, "DANGEROUS": 0}
    category_counts = {}
    repo_summary = {}

    for item in skills_meta:
        res = scan_folder(item["dir"], benchmark_link="/api/corpus")
        trust = res["skill_trust"]
        bd = trust["breakdown"]
        g = trust["grade"]
        v = res["verdict"]
        is_off = item["tag"] in {"offensive-by-design", "red-team"}
        segment = "offensive-by-design" if is_off else "general"

        grade_counts[g] = grade_counts.get(g, 0) + 1
        verdict_counts[v] = verdict_counts.get(v, 0) + 1

        cats_fired = sorted({f["category"] for f in res["findings"]})
        for f in res["findings"]:
            cat = f["category"]
            category_counts[cat] = category_counts.get(cat, 0) + 1

        rname = item["repo"]
        rs = repo_summary.setdefault(
            rname,
            {
                "repo": rname,
                "tag": item["tag"],
                "segment": segment,
                "note": item["repo_note"],
                "count": 0,
                "flagged_ge_25": 0,
                "grades": {"A+": 0, "B": 0, "C": 0, "D": 0},
            },
        )
        rs["count"] += 1
        if res["risk_score"] >= 25:
            rs["flagged_ge_25"] += 1
        if res.get("vendored_finding_count", 0) > 0:
            rs["with_vendored_findings"] = rs.get("with_vendored_findings", 0) + 1
        rs["grades"][g] = rs["grades"].get(g, 0) + 1

        rel_path = str(item["dir"].relative_to(ROOT)).replace("\\", "/") if item["dir"].is_relative_to(ROOT) else str(item["dir"])
        all_rules = sorted({f.get("rule_id", "") for f in res["findings"] if f.get("rule_id")})
        entries.append({
            "id": f"{rname}:{item['name']}:{item['sha256_16'][:6]}",
            "name": item["name"],
            "repo": rname,
            "tag": item["tag"],
            "segment": segment,
            "is_red_team": is_off,
            "path": rel_path,
            "files_scanned": res["files_scanned"],
            "risk_score": res["risk_score"],
            "flagged": res["risk_score"] >= 25,
            "verdict": v,
            "skill_trust": {
                "grade": g,
                "label": trust["label"],
                "trust_score": trust["trust_score"],
                "evasion_count": bd["evasion_count"],
                "credential_risk": bd["credential_risk"],
                "network_exfil_risk": bd["network_exfil_risk"],
                "unsafe_shell_risk": bd["unsafe_shell_risk"],
            },
            "finding_count": len(res["findings"]),
            "vendored_file_count": len(res.get("vendored_files", [])),
            "vendored_finding_count": res.get("vendored_finding_count", 0),
            "categories": cats_fired,
            "rules": all_rules,
        })

    for rs in repo_summary.values():
        cnt = rs["count"]
        rs["flag_rate"] = round(rs["flagged_ge_25"] / cnt, 4) if cnt else 0.0
        rs["a_plus_rate"] = round(rs["grades"].get("A+", 0) / cnt, 4) if cnt else 0.0

    entries.sort(key=lambda e: (-e["skill_trust"]["trust_score"], e["finding_count"], e["repo"], e["name"]))

    general_entries = [e for e in entries if e["segment"] == "general"]
    offensive_entries = [e for e in entries if e["segment"] == "offensive-by-design"]
    general_repos = [r for r in repo_summary.values() if r["segment"] == "general"]
    offensive_repos = [r for r in repo_summary.values() if r["segment"] == "offensive-by-design"]

    general_summary = _summarize_segment(general_entries, general_repos)
    offensive_summary = _summarize_segment(offensive_entries, offensive_repos)

    if skipped_meta is None:
        skipped_meta = [
            {"repo": r, "tag": t, "note": n, "exists": False, "http_status": 404}
            for r, t, n in CANDIDATE_REPOS
            if not (repos_dir / r.replace("/", "__")).is_dir()
        ]

    report = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scanner_version": VERSION,
        "source_type": "real_public_github_corpus",
        "total_skills": len(entries),
        "total_repos": len(repo_summary),
        "grade_counts": grade_counts,
        "verdict_counts": verdict_counts,
        "category_hit_counts": category_counts,
        "general_summary": general_summary,
        "non_redteam_summary": {
            "total": general_summary["total_skills"],
            "flagged_ge_25": general_summary["flagged_ge_25"],
            "unlabelled_flag_rate": general_summary["pooled_flag_rate"],
            "repo_weighted_flag_rate": general_summary["repo_weighted_flag_rate"],
            "certified_a_plus": general_summary["certified_a_plus"],
            "repo_weighted_a_plus_rate": general_summary["repo_weighted_a_plus_rate"],
        },
        "offensive_by_design_summary": offensive_summary,
        "red_team_summary": {
            "repo": "SnailSploit/claude-red",
            "total": offensive_summary["total_skills"],
            "flagged_ge_25": offensive_summary["flagged_ge_25"],
            "flag_rate": offensive_summary["pooled_flag_rate"],
        },
        "repositories": sorted(repo_summary.values(), key=lambda r: (r["segment"] != "general", -r["count"])),
        "skipped_unverified_repositories": skipped_meta,
        "general_skills": general_entries,
        "offensive_skills": offensive_entries,
        "skills": entries,
    }
    out_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description="Fetch verified public skill repos and generate SkillTrust report.")
    parser.add_argument("--fetch", action="store_true", help="Verify and shallow-clone missing public repos read-only")
    parser.add_argument("--repos-dir", default=str(REPOS_DIR))
    parser.add_argument("--out", default=str(HERE / "corpus_results.json"))
    parser.add_argument("--limit", type=int, default=0)
    args = parser.parse_args()

    repos_dir = Path(args.repos_dir).resolve()
    skipped = None
    if args.fetch:
        verified, skipped = fetch_verified_repos(repos_dir)
        print(f"Verified/cloned: {len(verified)} repos | Skipped/404: {len(skipped)} repos")
    report = build_corpus_report(repos_dir, Path(args.out).resolve(), limit=args.limit, skipped_meta=skipped)
    gs = report["general_summary"]
    os_sum = report["offensive_by_design_summary"]
    print(f"Scanned {report['total_skills']} unique skills across {report['total_repos']} repos -> {args.out}")
    print(
        f"General ({gs['total_skills']} skills, {gs['repo_count']} repos): "
        f"flagged={gs['flagged_ge_25']} | pooled_flag_rate={gs['pooled_flag_rate']:.2%} | "
        f"repo_weighted_flag_rate={gs['repo_weighted_flag_rate']:.2%} | "
        f"pooled_A+={gs['pooled_a_plus_rate']:.2%} | repo_weighted_A+={gs['repo_weighted_a_plus_rate']:.2%}"
    )
    print(
        f"Offensive-by-design ({os_sum['total_skills']} skills): "
        f"flagged={os_sum['flagged_ge_25']} ({os_sum['pooled_flag_rate']:.2%})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
