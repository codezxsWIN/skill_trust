# Competitor Benchmark Matrix

Isolated environment: `ecosystem/competitors/venv` (Python 3.12.10, outside SkillGuard's stdlib runtime).

| Tool | Installed Version | Status | Core 30 (Recall / FPR) | Hard 10 Dev Set (Recall / FPR) | 150-Sample Flagged | Runtime / Blocker Note |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **SkillGuard** | `3.1.0` | `ok` | 100.0% / 0.0% | 100.0% / 0.0% | 88/150 (58.7%) | Executed natively with zero native binary dependencies |
| **NVIDIA SkillSpector** | `2.14.0` | `not run` | not run | not run | not run | Installed skillspector==2.14.0 in competitors/venv, blocked at runtime: Error: SkillSpector could not load the scan workflow: Windows Application Control blocked the unsigned native module '_uuid_utils' at import. Every scan fails while this module cannot load. Workarounds: run SkillSpector in WSL or the provided Docker image, or ask your administrator to allowlist the |
| **Snyk Agent Scan** | `0.7.4` | `not run` | not run | not run | not run | Installed snyk-agent-scan==0.7.4 in competitors/venv, blocked at runtime: ImportError: DLL load failed while importing pyjson5: An Application Control policy has blocked this file. |
| **Cisco skill-scanner** | `2.3.3` | `not run` | not run | not run | not run | Installed cisco-ai-skill-scanner==2.3.3 in competitors/venv, blocked at runtime: ImportError: DLL load failed while importing yara_x: An Application Control policy has blocked this file. |
