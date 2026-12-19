# Threat model
Assets: user files, credentials (.env, SSH/AWS keys), browser cookies, system integrity, agent instruction hierarchy.
Attacker: malicious or compromised skill author; rug-pull updates after trust.
Vectors: prompt injection in SKILL.md, hidden Unicode/homoglyph/spaced/base64 instructions, unsafe shell (pipe-to-shell, rm -rf, sudo), credential reads, network exfiltration (webhooks/pastebins), excessive tool permissions, delayed behaviour.
Out of scope: runtime sandboxing, model alignment, network traffic inspection, binary malware.
Assumptions: scanner never executes scanned code; findings are evidence, not proof of malice; defensive/security-documentation context can false-positive.
