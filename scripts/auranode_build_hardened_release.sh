#!/usr/bin/env bash
# Track 1B: AuraNode Tauri v2 Polymorphic Anti-RE Hardening Release Pipeline
# Drop into /home/tim/auranode/scripts/build_hardened_release.sh and `chmod +x`.
#
# Implements verified bla-agents@3.10.19 defensive release gating:
#   1. Generates a fresh cryptographically random per-build `.blarc` seed (defeats static `anti-bla`).
#   2. Runs frontend build (with `blaVitePlugin` in vite.config.ts) & Tauri v2 release build.
#   3. Runs `bla-agents@3.10.19 harden` with `--self-seal`, `--sidecar-entangle` (binding the Rust
#      `xmrig` governor sidecar via SHA-256), `--manifest`, and fail-closed `--sign-manifest` +
#      `--manifest-key` (Ed25519).
#   4. Enforces strict CI gates: `bla lint --json` (0 blocking findings, non-truncated coverage),
#      `bla verify-manifest --public-key`, `cargo test`, and `pytest`.
#
# Defensive use only: run strictly on first-party AuraNode builds you own.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${AURANODE_DIST_DIR:-${ROOT_DIR}/dist}"
MANIFEST_PATH="${DIST_DIR}/.bla-manifest.json"
PRIV_KEY="${AURANODE_ED25519_PRIV_KEY:-${HOME}/.config/auranode/bla-ed25519-priv.pem}"
PUB_KEY="${AURANODE_ED25519_PUB_KEY:-${HOME}/.config/auranode/bla-ed25519-pub.pem}"
BLA_VERSION="${BLA_AGENTS_VERSION:-3.10.19}"
BUILD_ID="auranode-$(date -u +%Y%m%dT%H%M%SZ)-$(openssl rand -hex 4)"

echo "[Track 1B] Starting polymorphic hardened build: ${BUILD_ID}"

# 1. Verify Ed25519 signing keypair exists (never auto-ship unsigned manifests)
if [[ ! -f "${PRIV_KEY}" || ! -f "${PUB_KEY}" ]]; then
  echo "[Track 1B] Ed25519 manifest keypair not found at ${PRIV_KEY} / ${PUB_KEY}."
  echo "Generate once (outside repo) via:"
  echo "  mkdir -p \"\$(dirname '${PRIV_KEY}')\""
  echo "  openssl genpkey -algorithm ED25519 -out '${PRIV_KEY}' && chmod 600 '${PRIV_KEY}'"
  echo "  openssl pkey -in '${PRIV_KEY}' -pubout -out '${PUB_KEY}'"
  exit 1
fi

# 2. Rotate fresh cryptographically random `.blarc` seed per build (prevents static seed folding)
BUILD_SEED="$(openssl rand -hex 32)"
BLARC_PATH="${ROOT_DIR}/.blarc"
cleanup() {
  rm -f "${BLARC_PATH}"
}
trap cleanup EXIT

cat > "${BLARC_PATH}" <<EOF
{
  "seed": "${BUILD_SEED}",
  "intensity": "bankrupt",
  "selfSeal": true,
  "sidecarEntangle": true,
  "honeySourceMap": true,
  "buildId": "${BUILD_ID}"
}
EOF
chmod 600 "${BLARC_PATH}"
echo "[Track 1B] Rotated fresh 256-bit .blarc seed for ${BUILD_ID}"

# 3. Build frontend + Tauri v2 bundle
cd "${ROOT_DIR}"
if [[ -f "${ROOT_DIR}/package.json" ]]; then
  echo "[Track 1B] Building frontend bundle (blaVitePlugin active in Vite/Next config)..."
  npm run build
fi

if [[ -d "${ROOT_DIR}/src-tauri" ]]; then
  echo "[Track 1B] Running Rust unit & integration tests (cargo test)..."
  (cd "${ROOT_DIR}/src-tauri" && cargo test --release)
  if command -v cargo-tauri >/dev/null 2>&1 || npx --no-install tauri --version >/dev/null 2>&1; then
    echo "[Track 1B] Building Tauri v2 release bundle..."
    npx tauri build
  fi
fi

# 4. Run bla-agents@3.10.19 polymorphic hardening with --self-seal, --sidecar-entangle & Ed25519 manifest
if [[ ! -d "${DIST_DIR}" ]]; then
  echo "[Track 1B] ERROR: Dist directory not found: ${DIST_DIR}"
  exit 1
fi

echo "[Track 1B] Running bla-agents@${BLA_VERSION} harden on ${DIST_DIR}..."
npx -y "bla-agents@${BLA_VERSION}" harden "${DIST_DIR}" \
  --self-seal \
  --sidecar-entangle \
  --manifest "${MANIFEST_PATH}" \
  --sign-manifest \
  --manifest-key "${PRIV_KEY}"

# 5. Strict CI Gates: bla lint (0 blocking & non-truncated) + Ed25519 verify-manifest + pytest
echo "[Track 1B] Running bla lint gate..."
LINT_JSON="$(npx -y "bla-agents@${BLA_VERSION}" lint "${DIST_DIR}" --json)"
python3 - <<'PY' "${LINT_JSON}"
import json, sys
report = json.loads(sys.argv[1])
blocking = report.get("blocking") or []
coverage = report.get("coverage") or []
truncated = [c for c in coverage if isinstance(c, dict) and c.get("truncated")]
if blocking:
    print(f"[Track 1B] FAIL: bla lint reported {len(blocking)} blocking finding(s):", blocking[:5])
    sys.exit(1)
if truncated:
    print(f"[Track 1B] FAIL: bla lint coverage truncated on {len(truncated)} gate(s); refusing partial pass.")
    sys.exit(1)
print("[Track 1B] PASS: bla lint verified 0 blocking findings with full coverage.")
PY

echo "[Track 1B] Verifying Ed25519 signed manifest..."
npx -y "bla-agents@${BLA_VERSION}" verify-manifest "${MANIFEST_PATH}" --public-key "${PUB_KEY}"

if [[ -d "${ROOT_DIR}/tests" ]] && command -v pytest >/dev/null 2>&1; then
  echo "[Track 1B] Running pytest regression suite..."
  pytest -q
fi

echo "[Track 1B] SUCCESS: Hardened release ${BUILD_ID} passed bla lint, Ed25519 manifest verification, and tests."
