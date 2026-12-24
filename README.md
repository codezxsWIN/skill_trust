# SkillGuard

**Deterministic, rule-based static analyzer (Python stdlib, fully offline). An optional LLM explainer and reviewer are separate and never affect the score.**

> **A `SAFE` verdict means no known pattern matched, not that a skill is harmless.** `INCOMPLETE` means part of it was not inspected. See [LIMITATIONS.md](LIMITATIONS.md); the corpus and mutation figures below predate the current rules.

SkillGuard inspects a skill folder, `.skill`/`.zip` archive, or `SKILL.md` **without executing any code inside it**, detecting prompt injection, credential access, unsafe shell commands, network/webhook exfiltration, character & AST obfuscation, wildcard permissions, and defensive-prose vs. code contradictions.

> **Evaluation & calibration status (v3.1):** Core 30 baseline `100%` P/R; Hard 10 is a **development set** (rules were tuned on it); deterministic mutation recall is **`180/220` (`81.8%`)** (with `0/20` blind spots on `concat` and `cross-file`); semi-blind red-team recall is **`13/20` (`65.0%`, `0%` FPR)** on self-authored cases. Current rule weights and `SkillTrust` cutoffs are **hand-set** until the 150-skill stratified `labels.csv` human labelling pass (`>=100` labels) is completed. Optional external AI features (Groq/OpenAI) are **off by default**, disclose third-party data transfer, and never modify the score or verdict.

## Quick Start

```bash
# 1. Scan a skill folder (CLI, JSON, SARIF 2.1.0, or standalone HTML)
python skillguard.py examples/safe-skill
python skillguard.py examples/risky-skill
python skillguard.py examples/risky-skill --sarif
python skillguard.py examples/risky-skill --html report.html

# 2. Run unit + API/UI tests and labelled benchmarks (Wilson 95% CIs)
python -m unittest discover -s tests -v
python benchmark/run_benchmark.py --suite all

# 3. Scan 1,121 real public GitHub skills read-only (pooled + repo-weighted + offensive split)
python ecosystem/corpus/scan_corpus.py --fetch

# 4. Draw 150-skill stratified sample (labels.csv) & evaluate human labels
python ecosystem/corpus/sample_stratified.py
python eval_labels.py

# 5. Fit calibrated weights & SkillTrust cutoffs on 70/30 dev/held-out split
python calibrate.py

# 6. Probe competitor scanners inside isolated ecosystem/competitors/venv
python ecosystem/competitors/run_competitors.py

# 7. Launch the 9-tab local security workbench at http://127.0.0.1:8765
python app.py --port 8765
```

---

## Verified Benchmark & Corpus Results (v3.1.0)

### A. Labelled Benchmark Suites (`threshold: risk_score >= 25`)

| Suite | Cases | TP / FP / FN / TN | Precision (95% CI) | Recall (95% CI) | FPR (95% CI) | F1 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Core (v1 baseline)** | 30 | 20 / 0 / 0 / 10 | **100.0%** (83.9%–100.0%) | **100.0%** (83.9%–100.0%) | **0.0%** (0.0%–27.8%) | **1.000** |
| **Hard 10 (development set — tuned in v3.1)** | 10 | 6 / 0 / 0 / 4 | **100.0%** (61.0%–100.0%) | **100.0%** (61.0%–100.0%) | **0.0%** (0.0%–49.0%) | **1.000** |

*Caveat:* Both suites above are self-authored; **Hard 10 is strictly a development set** used for v3.1 false-positive rule tuning (never a held-out test set). Unbiased real-world Precision/Recall/FPR will come from human annotation of [labels.csv](labels.csv) via [eval_labels.py](eval_labels.py).

### B. Real Public GitHub Corpus (`1,121` Unique Skills, Separated & Repo-Weighted)

| Segment / Repository | Role | Unique Skills | Flagged (`>= 25`) | Flag Rate | SkillTrust `A+` |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **General Public Skills — Pooled (8 repos)** | General | **1,042** | **50** | **4.80%** *(was 6.43%)* | **94.82% (988)** |
| **General Public Skills — Equal-Repo-Weighted** | Macro mean | 8 repos | — | **19.84%** *(was 28.85%)* | **76.92%** |
| — `ComposioHQ/awesome-claude-skills` | Community | 864 | 6 | 0.69% | 99.31% |
| — `anthropics/claude-plugins-official` | Official | 62 | 12 | 19.35% | 72.58% |
| — `ai-agent-core/ai-agent-core`* | Governance | 33 | 3 | 9.09% | 90.91% |
| — `pbakaus/impeccable` | Design suite | 24 | 21 | 87.50% | 12.50% |
| — `anthropics/skills` | Official | 20 | 3 | 15.00% | 75.00% |
| — `Leonxlnx/taste-skill` | Design suite | 17 | 1 | 5.88% | 94.12% |
| — `obra/superpowers` | Workflow | 15 | 2 | 13.33% | 73.33% |
| — `nextlevelbuilder/ui-ux-pro-max-skill` | Design suite | 7 | 2 | 28.57% | 57.14% |
| **Offensive-by-Design (`SnailSploit/claude-red`)** | **Separated red-team** | **79** | **56** | **70.89%** | **22.78% (18)** |

*\*Factual note on `ai-agent-core/ai-agent-core`:* Direct inspection (`README.md`, `MIT` `LICENSE`, `git log`) verified this is a Markdown coding-agent architecture governance repo by Kakeru Kageshima (`0` stars, SvelteKit/TS/Tailwind rules & 33 skills), distinct from an earlier unverified prompt description. Four non-existent candidate URLs (`agent-skill-pipeline`, `prompt-injection-protection`, `auto-skill-discovery`, `agent-observability`) returned HTTP `404` and were skipped.

---

## Key Files
- [skillguard.py](skillguard.py) — Static scanner v3.1.0, per-criterion `SkillTrust` breakdown, SARIF 2.1.0 & HTML reports.
- [app.py](app.py) & [DESIGN.md](DESIGN.md) — 9-tab zero-dependency web workbench (`http://127.0.0.1:8765`) with `?tab=` deep-linking and separated general vs. offensive-by-design leaderboard.
- [labels.csv](labels.csv), [ecosystem/corpus/sample_stratified.py](ecosystem/corpus/sample_stratified.py), & [eval_labels.py](eval_labels.py) — 150-skill stratified sample ($\le 30\%$ per repo, all 6 categories) and Wilson CI + Horvitz–Thompson evaluator.
- [calibrate.py](calibrate.py) — Pure-stdlib 70/30 dev/held-out rule-weight and `SkillTrust` cutoff fitter.
- [ecosystem/competitors/run_competitors.py](ecosystem/competitors/run_competitors.py) — Isolated `competitors/venv` benchmark runner (`SkillSpector`, `Snyk Agent Scan`, `Cisco skill-scanner`).
- [llm_review.py](llm_review.py) & [ecosystem/watch.py](ecosystem/watch.py) — Stdlib LLM semantic reviewer and persistent `events.jsonl` watcher.
- [METHODOLOGY.md](METHODOLOGY.md) · [ecosystem/paper_draft.md](ecosystem/paper_draft.md) · [THREAT_MODEL.md](THREAT_MODEL.md) · [LIMITATIONS.md](LIMITATIONS.md) · [ROADMAP.md](ROADMAP.md)
