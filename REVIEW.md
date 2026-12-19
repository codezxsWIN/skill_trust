# SkillGuard — initial review brief
## What it is
Static scanner + labelled benchmark for AI agent skills (SKILL.md packs).
Reads skill folders without executing anything; scores 0-100 with evidence per finding.
## Why it exists
Plain scanners exist (NVIDIA SkillSpector, Snyk Agent Scan, Cisco skill-scanner).
The gap: published, honest accuracy numbers on labelled data, incl. evasion.
SkillGuard's contribution is measurement first, scanner second.
## Current results (honest)
- v1 on own 30 cases: 100% precision/recall (self-authored, overfit)
- v1 on 62 held-out cases: 34% recall, 23% false positives
- v2 in progress: AST checks, SARIF, HTML report, dev/test split, Wilson CIs,
  ~700 real public skills corpus (read-only, never executed)
## Reviewer checklist
1. Run: python3 benchmark/run_benchmark.py
2. Scan examples/safe-skill (expect 0) and examples/risky-skill (expect 100)
3. Check evasion handling in skillguard.py: normalize(), decode_blobs()
4. Judge: rule quality, false-positive handling, benchmark fairness, limitations honesty
## Known limitations
See LIMITATIONS.md. Headline: regex/static only, no semantic/LLM layer yet,
self-authored cases, English only, no runtime behaviour analysis.
