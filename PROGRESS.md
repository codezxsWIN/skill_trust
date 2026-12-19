# SkillGuard v3.1 Defensible Evaluation Progress

1. [done] Commit and tag v3.1 (b8381ab)
2. [done] Calibration check (smoke-test marker, >=100 human-label gate, Hard 10 dev-set label) (d7c007c)
3. [done] Attack _is_defensive_doc_line() with 25 hostile skills, harden without breaking Core 30 (8f6ae05)
4. [done] Separate vendored/minified code findings (w/ bundle PI/SG-OBF-002 hiding-place guard); impeccable 22/24 -> 0/24; pre-vendored snapshot saved
5. [done] Deterministic 20-skill x 11-technique mutation recall harness (180/220, 81.8%) + /api/mutations + Benchmarks UI panel
6. [done] Stdlib terminal label.py (2 annotators, Cohen's kappa) + ANNOTATION_GUIDE.md (32 lines) + unit test
7. [done] blind_redteam/ (20 hostile + 10 benign semi-blind, TP=13 FP=0 FN=7 TN=10), eval_blind.py, check_commit_separation.py, Dockerfile + run_competitors_linux.sh
8. [done] Updated METHODOLOGY.md (+16 lines) and ecosystem/paper_draft.md (+8 lines); no screenshots
