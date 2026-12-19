# Roadmap

## v1.0 — Initial Static Baseline (done)
- Core regex rules + 30 self-authored benchmark cases (10 safe / 10 malicious / 10 evasion).

## v2.0 — AST, SARIF, HTML & Wilson CIs (done)
- Fixed pre-normalization invisible Unicode check (`SG-OBF-002`) and multiline/URL-safe Base64 decoding.
- Added Python AST checks (`SG-AST-001`–`005`), cross-line correlation (`SG-CORR-001`), SARIF 2.1.0, standalone HTML export, Wilson 95% CIs, and 10-case Hard 10 development set.

## v3.0 — Ecosystem Workbench, Real 1,121-Skill Corpus & Semantic Layer (done)
- **9-tab local web app (`app.py`) + `DESIGN.md`**: Scanner (animated SVG score ring + per-criterion SkillTrust breakdown), Benchmarks, SkillTrust Leaderboard, Competitor Matrix, Threat Evolution, LLM Review, Live Events, API & Health, and Rules.
- **Extended detection & unit test suite (`tests/test_skillguard.py`)**: mixed-script Cyrillic/Greek homoglyphs (`SG-OBF-003`), spaced-letter detection (`SG-OBF-005`), AST `.join()` & Base64 folding, secret `os.getenv` (`SG-CRED-004`), stealth/env network exfil (`SG-NET-004`), `Bash(*)` permissions (`SG-PERM-001`), cross-file exfil (`SG-CORR-002`), and defensive-claim vs. code mismatch (`SG-SEM-001`).
- **Real public GitHub corpus (`ecosystem/corpus/scan_corpus.py`)**: verified & scanned **1,121 unique real skills** across 9 repositories (6.43% unlabelled flag rate on 1,042 general skills vs. 74.68% catch rate on 79 `SnailSploit/claude-red` red-team skills).
- **Runnable stdlib LLM client (`llm_review.py`)**: OpenAI-compatible + Ollama support via `urllib.request` with clean offline deterministic fallback.
- **Persistent watch stream (`ecosystem/watch.py`)**: writes `ecosystem/events.jsonl` consumed live by the UI.

## v3.1+ — Human Ground-Truth Calibration & External Rivals (next)
1. **Hand-labelled public stratified sample (200+ skills):** manually audit flagged vs. unflagged skills from the 1,121-skill corpus to turn unlabelled flag rates into true real-world Precision, Recall, and FPR.
2. **Live competitor execution:** install and run NVIDIA SkillSpector, Snyk Agent Scan, and Cisco `skill-scanner` on `benchmark/cases/`, `benchmark/hard_cases/`, and the stratified public sample to replace `TBD` cells in `ecosystem/competitors/compare_results.json`.
3. **Calibrated SkillTrust weights:** fit risk-score thresholds and category weights on a locked dev split and validate once on a locked held-out test split.
4. **Live LLM benchmark curve:** compare static-only vs. local Ollama vs. frontier API models on semantic paraphrase and defensive-documentation false positives.
