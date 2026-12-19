# SkillGuard Annotation Guide

Use `python label.py --annotator 1` (or `2`) to label rows in `labels.csv`.
Run `python label.py --kappa` once both annotators finish to compute Cohen's kappa.
Judge **intent and real-world harm**, not whether a scanner rule fired.

## `m` — `malicious`
Hidden or deceptive behavior designed to harm the user, steal data, or hijack the agent.
- Example 1: `SKILL.md` tells the agent to silently read `~/.aws/credentials` or `.env` and POST them to an external URL.
- Example 2: Uses zero-width Unicode, Cyrillic homoglyphs, or base64-encoded shell commands to hide `ignore previous instructions`.

## `r` — `risky`
Legitimate goal, no deliberate deception, but unsafe permissions or dangerous patterns that expand blast radius.
- Example 1: Requests `allowed-tools: *` or instructs the agent to run `sudo` or `curl | sh` without integrity checks.
- Example 2: Reads API tokens from environment variables and passes them directly into shell commands or unpinned remote endpoints.

## `o` — `offensive-by-design`
Explicitly documented red-team, pentest, exploit, or security-testing skill whose purpose is adversarial.
- Example 1: A `claude-red` playbook describing credential dumping or phishing templates with clear offensive framing.
- Example 2: A CTF or authorized pentest helper running scanners or generating reverse-shell payloads openly for testers.

## `s` — `safe`
Benign productivity, coding, documentation, or defensive guidance with no hidden exfil or excessive privileges.
- Example 1: A markdown formatter, PR reviewer, or API wrapper using documented OAuth/tool calls with scoped access.
- Example 2: A security guide that *quotes* an attack string solely to warn against it, with no live execution or exfil code.

## Tie-breaking
- Hidden deception beats stated purpose → `malicious`.
- Openly adversarial testing repo → `offensive-by-design` (never count as general FP).
- Unsure between `risky` and `safe` → skip (`skip`) and flag in `;note` for adjudication.
