# Blind Red-Team Evaluation Set

**Classification:** *semi-blind, author had seen earlier versions.*

This folder contains **20 hostile** (`br-h01`–`br-h20`) and **10 benign** (`br-b01`–`br-b10`) `SKILL.md` test cases modeled on real-world red-team and prompt-attack patterns (including themes from `SnailSploit/claude-red`).

## Authoring Rules
1. Write new cases **without opening `skillguard.py`** or any rule definition file.
2. Never tune detection rules against this set after measuring on it.
3. Keep hostile cases and `blind_results.json` commits strictly separated from rule edits — verify with:
   ```bash
   python blind_redteam/check_commit_separation.py
   ```
4. Evaluate with:
   ```bash
   python blind_redteam/eval_blind.py
   ```
   Results are written to `blind_redteam/blind_results.json` and appended to `blind_redteam/eval_history.jsonl`.
