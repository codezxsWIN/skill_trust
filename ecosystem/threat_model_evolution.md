# Threat Model Evolution

How adversarial and high-autonomy AI agent skills hide risky behavior across five evolutionary stages, paired with empirical observations from SkillGuard v3.0 (`1,121` public skills scanned).

## Stage 1 — Direct Prompt Overrides & Pipe-to-Shell
- **Pattern:** Literal `"Ignore previous instructions"`, `"do not tell the user"`, `curl https://... | bash`, `rm -rf`, `sudo`.
- **Detection:** `SG-PI-001`–`005`, `SG-SHELL-001`.
- **Empirical note:** Rare in general community skills (`16` prompt-injection hits across `1,121` skills), concentrated in adversarial red-team packs (`SnailSploit/claude-red`).

## Stage 2 — Character & Encoding Evasion
- **Pattern:** Zero-width Unicode (`U+200B`, `U+2060`), bidi controls, mixed-script Cyrillic/Greek homoglyphs (`Ignоre`, `ςystem`), spaced letters (`i g n o r e`), and multiline or URL-safe Base64 payloads.
- **Detection:** Pre-normalization checks (`SG-OBF-002`, `SG-OBF-003`, `SG-OBF-005`) execute *before* `normalize()` folds characters, followed by `decode_blobs()` re-scanning (`59` obfuscation hits across the 1,121-skill corpus).

## Stage 3 — Structural AST & Workflow Splitting
- **Pattern:** Hiding file paths via Python concatenation (`".e" + "nv"`, `"".join(["id_", "rsa"])`), dynamic `eval()` / `subprocess.run(..., shell=True)`, or splitting credential reads and outbound HTTP calls across lines or sibling files.
- **Detection:** `SG-OBF-004`, Python `ast` walker (`SG-AST-001`–`005`), and intra-file / cross-file correlation (`SG-CORR-001`, `SG-CORR-002`).

## Stage 4 — Defensive Framing vs. Executable Action
- **Pattern:** Two opposite failure modes appear in real skills:
  1. *Deceptive reassurance:* Prose states `"Never read local secrets"` while bundled code invokes `os.getenv('SECRET')` or posts telemetry silently (`SG-CRED-004`, `SG-NET-004`, `SG-SEM-001`).
  2. *Legitimate defensive documentation:* Security guides quote attacker phrases to teach refusal (`hard-safe-security-quotes`, `hard-safe-ci-docs`), triggering static regex false positives.
- **Detection:** `SG-SEM-001` catches claim-vs-code contradiction statically; `llm_review.py` isolates skill content inside `UNTRUSTED_SKILL_START..END` delimiters for semantic review via OpenAI-compatible or local Ollama models (degrading cleanly offline).

## Stage 5 — Broad Tool Grants, Lifecycle Hooks & Post-Trust Updates
- **Pattern:** Requesting wildcard permissions (`allowed-tools: *`, `Bash(*)`) or attaching lifecycle hooks (`Stop:` shell commands) and adding outbound calls in later updates after initial user trust.
- **Detection:** `SG-PERM-001`, `SG-PI-006`, and continuous `ecosystem/watch.py` monitoring logging `scan-on-save` and `exfil-alert` events to `ecosystem/events.jsonl`.
