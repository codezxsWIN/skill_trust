# Limitations
- Static regex rules: paraphrase/semantic attacks can evade; defensive docs can false-positive.
- Self-authored benchmark cases overfit v1 (100% own vs 34% recall held-out).
- English-only patterns; no AST/dataflow in v1 (planned v2).
- Score is heuristic, not calibrated probability.
- No runtime/dynamic analysis; delayed/rug-pull behaviour only partially detectable.
