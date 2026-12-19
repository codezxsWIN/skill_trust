#!/usr/bin/env bash
# Run SkillSpector, Snyk Agent Scan, and Cisco skill-scanner inside Linux/Docker.
# Does not bypass Windows Application Control; run natively on Linux or via:
#   docker build -t skillguard-competitors . && docker run --rm -v "$PWD:/workspace" skillguard-competitors
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT_DIR="${ROOT}/ecosystem/competitors/linux_outputs"
mkdir -p "${OUT_DIR}"

echo "=== Versions ==="
python3 --version
for pkg in skillspector snyk-agent-scan cisco-ai-skill-scanner; do
  python3 -m pip show "${pkg}" 2>/dev/null | grep -E '^(Name|Version):' || echo "${pkg}: not installed"
done

TARGETS=(
  "${ROOT}/benchmark/cases"
  "${ROOT}/benchmark/hard_cases"
)

echo "=== Running SkillSpector ==="
if command -v skillspector >/dev/null 2>&1; then
  for t in "${TARGETS[@]}"; do
    name="$(basename "$t")"
    skillspector scan "${t}" --output "${OUT_DIR}/skillspector_${name}.json" || echo "skillspector failed on ${name}"
  done
else
  echo "skillspector CLI not found; skipping."
fi

echo "=== Running Snyk Agent Scan ==="
if command -v snyk-agent-scan >/dev/null 2>&1; then
  for t in "${TARGETS[@]}"; do
    name="$(basename "$t")"
    snyk-agent-scan "${t}" --json > "${OUT_DIR}/snyk_${name}.json" || echo "snyk-agent-scan failed on ${name}"
  done
else
  echo "snyk-agent-scan CLI not found; skipping."
fi

echo "=== Running Cisco skill-scanner ==="
if command -v skill-scanner >/dev/null 2>&1; then
  for t in "${TARGETS[@]}"; do
    name="$(basename "$t")"
    skill-scanner scan-all "${t}" --format json --output "${OUT_DIR}/cisco_${name}.json" || echo "cisco skill-scanner failed on ${name}"
  done
else
  echo "skill-scanner CLI not found; skipping."
fi

echo "Outputs written under ${OUT_DIR}"
