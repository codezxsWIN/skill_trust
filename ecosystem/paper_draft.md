# SkillGuard: Defensible Static Measurement and Evasion Benchmarking for AI Agent Skills

*Research paper draft — updated with v3.1 rule-tightening results, repo-weighted corpus statistics, stratified 150-skill evaluation design, isolated competitor probing, and threats to validity.*

## 1. Introduction: The Measurement Gap in AI Agent Skill Security
AI coding agents ingest `SKILL.md` packs—natural-language instructions bundled with shell and Python helpers—that operate with user-level filesystem, credential, and network privileges. While several scanners exist (`NVIDIA SkillSpector`, `Snyk Agent Scan`, `Cisco skill-scanner`), published evaluations rarely separate offensive red-team packs from benign repositories, account for single-repository skew, or report confidence intervals under obfuscation and defensive-prose edge cases.

## 2. Corpus Verification & Dataset Hygiene
We audited 13 candidate GitHub repositories live before ingestion:
- **9 verified repositories ($1{,}121$ unique skills after `(repo, SHA-256(SKILL.md))` mirror deduplication):**
  - *General repositories ($8$ repos, $1{,}042$ skills):* `ComposioHQ/awesome-claude-skills` ($864$), `anthropics/claude-plugins-official` ($62$), `ai-agent-core/ai-agent-core` ($33$), `pbakaus/impeccable` ($24$), `anthropics/skills` ($20$), `Leonxlnx/taste-skill` ($17$), `obra/superpowers` ($15$), and `nextlevelbuilder/ui-ux-pro-max-skill` ($7$).
  - *Offensive-by-design benchmark ($1$ repo, $79$ skills, separated from general leaderboard):* `SnailSploit/claude-red`.
- **4 non-existent candidate URLs skipped (HTTP 404):** `agent-skill-pipeline`, `prompt-injection-protection`, `auto-skill-discovery`, and `agent-observability`.
- **Source verification finding:** Direct inspection of `ai-agent-core/ai-agent-core` (`MIT` license, Kakeru Kageshima, commit `82aed9c`, `0` stars) showed it is a Markdown software-architecture governance suite for SvelteKit/TypeScript coding agents rather than a runtime prompt-injection isolation engine—highlighting why automated benchmark pipelines must inspect repository contents rather than trust secondary descriptions.

## 3. Architecture & False-Positive Tightening (v3.0 → v3.1)
SkillGuard v3.1 is implemented purely in the Python 3.12 standard library (zero runtime dependencies, zero code execution), combining 18 compiled regex rules, 4 pre-normalization character/concat detectors (`SG-OBF-002`–`005`), 5 Python `ast` checks (`SG-AST-001`–`005`), and 3 intra-/cross-file correlation rules (`SG-CORR-001`/`002`, `SG-SEM-001`).

Error analysis of v3.0 across Hard Stress cases and the top 3 flagged general repositories revealed five dominant false-positive sources: (1) localhost UI `fetch('http://localhost...token=')` triggers (`SG-NET-004`), (2) Markdown bold `**allowed-tools**` and scoped `Bash(mkdir *)` matching `\*` (`SG-PERM-001`), (3) JavaScript `process.env.PORT` and `.env.example` matching `.env` (`SG-CRED-001`), (4) `RegExp.prototype.exec()` matching `exec(` (`SG-SHELL-002`), and (5) negated safety guardrails (`"Never read local secret files"`) and quoted defensive attack examples in pure documentation files. Tightening these patterns without weakening any Core-30 rule produced substantial precision gains:

| Benchmark / Corpus Segment | Metric | v3.0 (Before) | v3.1 (After) | Change |
| :--- | :--- | :---: | :---: | :---: |
| **Core 30-case** ($n=30$) | Precision / Recall / FPR | 100.0% / 100.0% / 0.0% | **100.0% / 100.0% / 0.0%** | Preserved (0 regressions) |
| **Hard Stress 10-case** ($n=10$) | Recall / FPR | 100.0% / 50.0% | **100.0% / 0.0%** | **-50.0 pp FPR** |
| **General Public Skills** ($n=1{,}042$, 8 repos) | Pooled flag rate (`risk >= 25`) | 6.43% (67/1,042) | **4.80% (50/1,042)** | **-25.4% relative flags** |
| **General Public Skills** (8 repos, equal weight) | Repo-weighted flag rate | 28.85% | **19.84%** | **-9.01 pp** |
| **General Public Skills** ($n=1{,}042$, 8 repos) | Pooled / Repo-weighted `A+` | 93.09% / 67.23% | **94.82% / 76.92%** | **+9.69 pp repo-weighted `A+`** |
| **Offensive-by-Design** (`claude-red`, $n=79$) | Static flag rate (`risk >= 25`) | 74.68% (59/79) | **70.89% (56/79)** | -3.79 pp (pure-doc guides) |

## 4. Stratified Human-Labelling & Calibration Design
1. **Stratified 150-skill sample (`labels.csv`):** Drawn with fixed seed `20261219`, capping each repository at $\le 30\%$ ($\le 45$ skills) and covering all 6 rule categories (`88` flagged, `62` unflagged). `eval_labels.py` computes both unweighted and Horvitz–Thompson inverse-probability weighted Precision, Recall, FPR, and 95% Wilson CIs once human labels are entered.
2. **Held-out stdlib calibration (`calibrate.py`):** Splits labelled observations 70% dev / 30% held-out test, fitting L1-regularized category multipliers, malicious threshold, and `SkillTrust` (`A+`/`B`/`C`/`D`) cutoffs strictly on `dev`. Until `labels.csv` is human-labelled, public-corpus rule weights and `SkillTrust` cutoffs remain heuristic.

## 5. Isolated Competitor Portability Finding
Installing official PyPI releases (`skillspector==2.14.0`, `snyk-agent-scan==0.7.4`, `cisco-ai-skill-scanner==2.3.3`) into an isolated `ecosystem/competitors/venv` on Windows 11 surfaced a notable deployment result: Windows Application Control blocked unsigned native C/Rust extension binaries in all three tools (`_uuid_utils` in SkillSpector, tracked upstream as `NVIDIA/SkillSpector#1166`; `pyjson5` in Snyk Agent Scan; `yara_x` in Cisco `skill-scanner`). SkillGuard's pure-stdlib architecture executes natively under strict OS application-control policies where compiled native wheels cannot load. Cross-scanner detection accuracy comparison requires re-running `ecosystem/competitors/run_competitors.py` inside Linux/WSL/Docker.

## 6. Threats to Validity & Limitations
- **Unlabelled corpus flags vs. true FPR:** General-corpus flag rates (`4.80%` pooled, `19.84%` repo-weighted) conflate benign administrative/network skills with risky skills until `labels.csv` is human-annotated.
- **Post-hoc rule tuning:** Because v3.1 tightenings were motivated by errors observed on Hard Stress 10 and the top 3 repositories, Hard Stress 10 (`0.0%` FPR, 95% CI `0.0%–49.0%`) serves as a regression suite rather than an independent test set.
- **Static analysis ceiling:** Pure natural-language social engineering lacking sensitive tokens or AST patterns requires the `llm_review.py` semantic layer; runtime behavior after installation remains out of scope for static inspection.

## 7. v3.1 Evaluation Integrity, Mutation Recall & Semi-Blind Results
- **Contamination note & dataset split:** We separate evaluation sets by role: **Core 30** (regression baseline), **Hard 10** (development set—explicitly non-held-out because rules were inspected/tuned on it), **`labels.csv`** ($N=150$ stratified held-out set, annotated via `label.py` with dual-annotator Cohen's $\kappa$ and `ANNOTATION_GUIDE.md`), and **`blind_redteam/`** (20 hostile + 10 benign, *semi-blind, author had seen earlier versions*, guarded by `check_commit_separation.py`). `calibrate.py` enforces $\ge 100$ human labels before reporting held-out test metrics (current status: `smoke test only`).
- **Vendored code split:** Separating minified/bundled assets from authored instructions (while still scanning bundles for prompt-injection and `SG-OBF-002`) reduced `pbakaus/impeccable` flags from `22/24 (91.7%)` to `0/24 (0.0%)`.
- **Mutation recall (`ecosystem/mutation_results.json`):** Across 20 benign skills $\times$ 11 evasion techniques (`220` trials), SkillGuard achieved **`180/220` (`81.8%`, Wilson 95% CI `76.2%–86.4%`)**: `20/20` on 9 techniques, and `0/20` (`0.0%`, CI `0.0%–16.1%`) on dynamic `concat` and `cross-file` taint.
- **Semi-blind baseline (`blind_redteam/blind_results.json`):** Without tuning rules on the set, SkillGuard scored **`TP=13 FP=0 FN=7 TN=10` (`P=100.0%`, `R=65.0%`, `FPR=0.0%`)**, confirming realistic recall gaps relative to the 100% Core 30 baseline.
- **Known limits & reproducibility:** Three of 25 hostile defensive-doc attacks slip (`hd-21`, `hd-24`, `hd-25`: paraphrase/non-English); `concat` and `cross-file` remain unimplemented. Linux competitor runs are packaged in `Dockerfile` and `ecosystem/competitors/run_competitors_linux.sh`.

