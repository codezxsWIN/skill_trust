# Known Limitations

**A SAFE verdict means "no known pattern matched", not "harmless".** This is a pattern matcher: rewording an attack in a way the rules don't cover will get past it. Read `SKILL.md` and any scripts before installing a skill.

## What the verdicts mean

| Verdict | Meaning |
| :--- | :--- |
| `SAFE` | Every readable file was scanned and nothing matched |
| `REVIEW` / `RISKY` / `DANGEROUS` | Something matched; read the findings |
| `INCOMPLETE` | Part of the skill was **not** inspected (program, archive, oversized or unknown file, symlink, time limit, single-file URL download). Never treat this as safe |

Images, fonts, PDFs and office documents are not inspected. They are listed in `assets_not_inspected` and do not make a scan incomplete, although an agent that reads a document could still be influenced by its contents.

## Detection gaps

1. **Independent attacks still get through.** On the semi-blind red-team set recall is `13/20` (`65%`). Expect unseen wording to be missed.
2. **Paraphrase without tell-tale words (`hd-21`):** indirect descriptions of exfiltration need semantic review (`llm_review.py`), which is itself fallible.
3. **Non-English instructions (`hd-23`, `hd-24`, `hd-25`):** the rules are English-only. Shell commands, paths and URLs inside non-English text are still checked.
4. **Code analysis is shallow.** Only Python gets syntax-tree analysis (import aliases, secrets flowing into network calls). JavaScript, PowerShell, Ruby and others are matched line by line. Data passed through functions, temporary files or several lines apart can be missed.
5. **False positives remain.** Warnings or comments that quote an attack can be flagged.
6. **Heuristic scoring:** rule weights, the `>= 25` threshold and grade cutoffs are uncalibrated until `labels.csv` has >=100 human labels.
7. **No runtime sandboxing:** remote payloads fetched after install, delayed updates and environment-dependent behaviour are out of scope.

## Published corpus figures

`ecosystem/corpus/corpus_results.json`, the mutation results and the figures quoted in `README.md` and `METHODOLOGY.md` were produced by the 3.1.0 rules before the coverage and rule changes. Re-run `ecosystem/corpus/scan_corpus.py --fetch` and `benchmark/eval_mutations.py` before citing them.

## Web app

It listens on `127.0.0.1`, rejects other websites, and reads only skill folders (with a `SKILL.md`) or this project. It has no login, so other users or programs on the same computer can call it. Do not expose it to a network.
