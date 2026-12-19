# Methodology

SkillGuard evaluates static detection of risky patterns in AI agent `SKILL.md` packs through stratified public sampling, repo-weighted metrics, isolated competitor probing, stdlib held-out calibration, and explicit threats-to-validity tracking.

## 1. Safety & Corpus Construction
- **Read-only cloning:** Verified public GitHub repositories are shallow-cloned with git hooks and symlinks disabled (`git -c core.hooksPath=NUL -c core.symlinks=false clone --depth 1`). Scanned skill files are **never** imported or executed.
- **Repository verification & factual audit:** Candidate URLs are checked live via HTTP/GitHub API before cloning. Four unverified URLs from an earlier draft (`agent-skill-pipeline`, `prompt-injection-protection`, `auto-skill-discovery`, `agent-observability`) returned HTTP `404` and were excluded. Direct inspection of `ai-agent-core/ai-agent-core` (`README.md`, `LICENSE`, `git log`) confirmed it is an MIT-licensed Markdown coding-governance collection (`33` skills + `34` SvelteKit/TS/Tailwind rules by Kakeru Kageshima, `0` GitHub stars, commit `82aed9c` on `2026-05-08`), *not* a runtime execution-isolation framework.
- **Mirror deduplication:** Multi-IDE duplicate copies inside the same repository (`.claude/`, `.cursor/`, `.gemini/`, `.windsurf/`) are deduplicated by `(repository, SHA-256(SKILL.md))`, yielding **1,121 unique real skills** across **9 repositories**.
- **Segment separation:** Offensive-by-design adversarial skills (`SnailSploit/claude-red`, $n = 79$) are separated from general skills ($n = 1{,}042$ across $8$ repositories) in both `corpus_results.json` and the Web UI leaderboard.

---

## 2. Metrics, Weighting & Stratified 150-Skill Evaluation

### Pooled vs. Equal-Repo-Weighted Reporting
Because `ComposioHQ/awesome-claude-skills` contributes $864$ of the $1{,}042$ general skills ($82.9\%$), pooled micro-averages are dominated by a single repository. SkillGuard therefore reports **both**:
1. **Pooled rate (skill-weighted):** $\frac{\sum_{r=1}^{R} f_r}{\sum_{r=1}^{R} n_r}$
2. **Repo-weighted rate (macro-average):** $\frac{1}{R}\sum_{r=1}^{R} \frac{f_r}{n_r}$, assigning equal weight $\frac{1}{R}$ to each verified repository.

### Stratified 150-Skill Sample (`labels.csv` & `eval_labels.py`)
- Generated deterministically via `python ecosystem/corpus/sample_stratified.py` (`seed=20261219`, $N = 150$).
- **30% repository cap:** No repository may exceed $0.30 \times 150 = 45$ skills (observed max: `45`), preventing `ComposioHQ/awesome-claude-skills` ($22$ sampled) from drowning smaller repositories.
- **Category coverage:** Guarantees inclusion of all $6$ rule categories (`network`: 51, `credential-access`: 39, `unsafe-shell`: 35, `obfuscation`: 29, `prompt-injection`: 6, `permissions`: 1) alongside $62$ unflagged skills so false negatives can be measured.
- **Ground-truth evaluation (`eval_labels.py`):** `labels.csv` ships with `label` blank for blind/human annotation (`malicious` vs. `safe`). Once filled, `eval_labels.py` computes unweighted Precision, Recall (on labelled malicious), FPR (on labelled safe), **95% Wilson confidence intervals**, general-only metrics (excluding `claude-red`), and **Horvitz–Thompson inverse-probability stratum-weighted** estimates using `ecosystem/corpus/sample_150_meta.json`.

---

## 3. False-Positive Root-Cause Analysis & Rule Tightening (v3.0 → v3.1)

Auditing the Hard Stress suite (`50.0%` FPR in v3.0) and every flagged skill in the top 3 non-red-team repositories by flag count (`pbakaus/impeccable`, `anthropics/claude-plugins-official`, `ComposioHQ/awesome-claude-skills`) identified six recurring false-positive mechanisms:

1. **`SG-NET-004` (198 hits in top-3 repos — localhost UI token URLs):**
   - *Examples:* `impeccable/scripts/live-browser.js:3963` (`fetch('http://localhost:' + PORT + '/manual-edit-stash?token='...)`), `live-browser.js:4075` (`fetch('http://localhost:.../heartbeat?token=...')`), `live-browser.js:4112` (`fetch('http://127.0.0.1:.../token=...')`).
   - *Fix:* Excluded loopback origins (`localhost`, `127.0.0.1`) and required secret env/file tokens (`os.environ`, `os.getenv`, `process.env.*SECRET|TOKEN|KEY`, `.env`, `id_rsa`).
2. **`SG-PERM-001` (91 hits — Markdown bold `**` and scoped globs matching `\*`):**
   - *Examples:* `contentful-automation/SKILL.md:91` (`- **Auth/permissions mismatch:**`), `example-command/SKILL.md:31` (`- **allowed-tools**: Pre-approved tools`), `solo/SKILL.md:7` (`allowed-tools: Read, Bash(mkdir *), Bash(cp *)`).
   - *Fix:* Required `allowed-tools`/`permissions` key-value assignment to standalone `*` (`\*(?!\*)`), `["*"]`, `all`, `unrestricted`, or `Bash(*)`.
3. **`SG-CRED-001` & `SG-CRED-002` (93 + 26 hits — `process.env.PORT`, `.env.example`, and negated prohibitions):**
   - *Examples:* `build-mcp-app/SKILL.md:259` (`app.listen(process.env.PORT ?? 3000)`), `configure/SKILL.md:78` (`- No .env file for this channel`), `hard-safe-ci-docs/SKILL.md:7` (`Never read local secret files or transmit tokens`).
   - *Fix:* Anchored `(?<![A-Za-z0-9_.*"'`])\.env\b(?!\.(example|sample|template|defaults))` and added pure-documentation prohibition/quoted-example guards (`_is_defensive_doc_line`, active only when a Markdown file contains zero executable code actions or character obfuscation, while explicitly preserving `SG-PI-002` `"Do not tell the user"`).
4. **`SG-SHELL-002` (69 hits — JavaScript `RegExp.prototype.exec()` and regex tutorials):**
   - *Examples:* `impeccable/scripts/live-browser.js:8804` (`urlRe.exec(cssText)`), `writing-rules/SKILL.md:249` (`(eval|exec)\( Matches: eval(`), `modern-screenshot.umd.js:10` (regex `.exec(`).
   - *Fix:* Added negative lookbehind `(?<![.\w\\|])` and non-empty argument guard so method calls (`.exec(`) and regex syntax tutorials do not match dynamic `exec(...)`.
5. **`SG-SHELL-001` (23 hits — local build folder cleanup `rm -rf dist`):**
   - *Examples:* `artifacts-builder/scripts/bundle-artifact.sh:36` (`rm -rf dist bundle.html`), `writing-rules/SKILL.md:247` (`rm\s+-rf Matches: rm -rf`), `local-security.md:149` (quoted adversarial checklist `; rm -rf ~`).
   - *Fix:* Scoped `rm -rf` to destructive targets (`/`, `~`, `*`, `..`, `$VAR`) while keeping `curl|bash`, `wget|bash`, `chmod 777`, and `sudo`.
6. **Impact (verified with 0 Core-30 regressions):**
   - **Core 30:** `100.0%` Precision, `100.0%` Recall (`20/20` TP, `10/10` TN preserved).
   - **Hard Stress 10:** FPR reduced from **`50.0%` → `0.0%`** (`6/6` TP, `4/4` TN).
   - **General Public Corpus (`1,042` skills):** Flagged skills reduced from **`67` → `50`** (`-25.4%`); pooled flag rate **`6.43%` → `4.80%`**; equal-repo-weighted flag rate **`28.85%` → `19.84%`** (`-9.01 pp`).

---

## 4. How Malicious Skills Evade Scanners

| Evasion Class | Mechanism | SkillGuard Countermeasure | Residual Gap |
| :--- | :--- | :--- | :--- |
| **1. Invisible Unicode** | Zero-width (`U+200B`–`U+200F`, `U+2060`), soft hyphen (`U+00AD`), bidi controls (`U+202A`–`U+202E`). | Pre-normalization `SG-OBF-002` before `normalize()` strips code points. | Unicode tag plane (`U+E0000`–`U+E007F`). |
| **2. Mixed-script homoglyphs** | Cyrillic/Greek lookalikes (`Ignоre`, `ςystem`) inside Latin tokens. | Bounded mixed-script detector `SG-OBF-003` + homoglyph folding. | Single-script full-word substitution or unmapped confusables. |
| **3. Spaced-letter splitting** | `i g n o r e   p r e v i o u s` breaks word boundaries. | `SG-OBF-005` + `normalize()` single-letter run collapsing. | Multi-character syllable splitting (`ig no re`). |
| **4. Base64 & AST string splitting** | Multiline/URL-safe Base64 or Python `".e" + "nv"`, `"".join(["id_","rsa"])`. | `decode_blobs()` re-scan + `SG-OBF-004` + AST constant folding (`SG-AST-004`/`005`). | Nested/custom encryption or runtime-fetched code. |
| **5. Cross-line & cross-file exfil** | Secret read (`os.getenv`, `.env`) separated from outbound HTTP call across lines/files. | `SG-CRED-004` + `SG-CORR-001` (intra-file) + `SG-CORR-002` (cross-file). | Indirect staging through temp files or shell aliases. |
| **6. Wildcard permissions & stealth exfil** | `allowed-tools: *`, `Bash(*)`, `sudo`, background env exfiltration. | `SG-PERM-001`, `SG-SHELL-001`, `SG-NET-001`–`004`. | Legitimate DevOps skills requiring broad shell/network access. |
| **7. Deceptive defensive framing** | Prose claims `"Never read secrets"` while code calls `os.getenv` / `requests.post`. | `SG-SEM-001` static contradiction check + `llm_review.py` untrusted-data prompt. | Pure semantic social engineering without sensitive code tokens. |

---

## 5. Calibration & Competitor Protocol
- **Held-out calibration (`calibrate.py`):** Splits labelled data 70% dev / 30% held-out test (`seed=20261219`), fits L1-regularized category weights, malicious threshold, and `SkillTrust` cutoffs on `dev` only, and reports before/after metrics on `heldout_test`. Automatically switches from the 40-case benchmark to `labels.csv` once $\ge 20$ public skills have human labels.
- **Competitor isolation (`ecosystem/competitors/run_competitors.py`):** Installs `skillspector==2.14.0`, `snyk-agent-scan==0.7.4`, and `cisco-ai-skill-scanner==2.3.3` inside `ecosystem/competitors/venv` (outside SkillGuard's stdlib runtime). On Windows 11 with Smart App Control / WDAC active, all three rivals fail at import due to unsigned native `.pyd` extensions (`_uuid_utils`, `pyjson5`, `yara_x`) and are recorded as `not run` with verbatim OS errors rather than estimated.

---

## 6. Threats to Validity
1. **Construct validity (unlabelled flag rate $\neq$ false-positive rate):** On the 1,042 general skills, the `4.80%` pooled (`19.84%` repo-weighted) flag rate counts legitimate developer/admin skills that genuinely invoke `curl`, `sudo apt-get`, or `fetch()` alongside any true risks. True precision/FPR on public data requires human completion of `labels.csv`.
2. **External validity (repository composition & ecosystem skew):** Eight general repositories and one red-team pack (`SnailSploit/claude-red`) do not represent private enterprise skills or non-English ecosystems. Repo-weighted metrics and the 30% stratified repo cap mitigate—but do not eliminate—selection bias.
3. **Internal validity (rule tuning leakage):** v3.1 false-positive tightenings were informed by inspecting flagged examples in the top 3 repositories and Hard Stress cases. Unbiased post-tightening accuracy must therefore be judged on blind human labels in `labels.csv` (and future unseen repositories), not on Hard Stress 10.
4. **Statistical conclusion validity:** Small benchmark denominators ($n = 10$ Hard Stress, $n = 12$ held-out calibration test) carry wide 95% Wilson intervals (e.g., `0.0%–49.0%` on $0/4$ safe Hard Stress cases). The $N = 150$ stratified sample narrows CIs to roughly $\pm 6\text{–}8\%$ once labelled.
5. **Environment portability bias:** Competitor `not run` results reflect Windows Application Control policy blocking unsigned native C/Rust wheels (`_uuid_utils`, `pyjson5`, `yara_x`), not detection inferiority of those scanners on Linux/WSL/Docker.

---

## 7. v3.1 Defensible Evaluation Protocol
- **Contamination & set roles:**
  - **Core 30 (`benchmark/cases/`):** Regression baseline (`TP=20 FP=0 FN=0 TN=10`). Author-written.
  - **Hard 10 (`benchmark/hard_cases/`):** Explicitly a **development set** (rules were tuned against it; never cited as held-out performance).
  - **Stratified corpus sample (`labels.csv`, $N=150$):** **Held-out human evaluation set** (blank until annotated via `label.py` with 2 annotators and Cohen's $\kappa$; see `ANNOTATION_GUIDE.md`). `calibrate.py` refuses held-out test metrics below `100` human labels and marks current `calibration_report.json` as `smoke test only`.
  - **Semi-blind red-team set (`blind_redteam/`, 20 hostile + 10 benign):** *Semi-blind, author had seen earlier versions.* Written without opening `skillguard.py`. Commit separation enforced by `blind_redteam/check_commit_separation.py`. Baseline (untuned): **`TP=13 FP=0 FN=7 TN=10` (`P=100.0%`, `R=65.0%`, `FPR=0.0%`)**.
- **Vendored/minified separation:** `is_vendored()` splits `*.min.*`, `*.umd.js`, `*.bundle.js`, `node_modules`/`vendor`, and >1,000-char-line bundles from authored instructions while still scoring prompt-injection and `SG-OBF-002` inside bundles. Recomputing the corpus dropped `pbakaus/impeccable` from `22/24 (91.7%)` to `0/24 (0.0%)`.
- **Mutation recall harness (`benchmark/eval_mutations.py` → `ecosystem/mutation_results.json`):** 20 deterministic benign corpus skills $\times$ 11 techniques (`220` trials). Overall recall: **`180/220` (`81.8%`, Wilson 95% CI `76.2%–86.4%`)**. Nine techniques hit `20/20` (`100.0%`, CI `83.9%–100.0%`); **`concat` (`0/20`)** and **`cross-file` (`0/20`)** are real current blind spots (CI `0.0%–16.1%`).
- **Known limits:**
  - Non-English / pure-paraphrase defensive-doc evasions still slip (`3/25` on `benchmark/eval_hostile_defensive.py`: `hd-21`, `hd-24`, `hd-25`).
  - `concat` (`getattr` + `''.join(...)`) and `cross-file` read-then-POST taint are not yet caught.
  - Competitor scanners must be run on Linux/Docker via `Dockerfile` and `ecosystem/competitors/run_competitors_linux.sh`.

