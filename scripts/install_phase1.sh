#!/usr/bin/env bash
# =============================================================================
# x402-extract-mcp Hardened Ubuntu/Zorin Phase 1 & Canary Bootstrap Installer
#
# Enforces Asymmetric Harness & Privilege Isolation:
#   - Creates non-login `x402swarm` system user for API & optimizer services
#   - Locks benchmarks/shadow_set.readonly.json to root:x402swarm (chmod 440)
#   - Verifies SHA-256 integrity against benchmarks/shadow_set.sha256
#   - Provisions root-only /etc/x402-treasury.env (chmod 600) for sweep keys
#   - Installs systemd units/timers and optional Caddy reverse proxy
#
# Usage:
#   sudo ./scripts/install_phase1.sh --no-caddy
#   sudo ./scripts/install_phase1.sh --domain extract.example.com
#   ./scripts/install_phase1.sh --dry-run --no-caddy
# =============================================================================
set -euo pipefail

INSTALL_DIR="/opt/x402-extract-mcp"
TREASURY_ENV_FILE="/etc/x402-treasury.env"
SERVICE_USER="x402swarm"
DOMAIN=""
USE_CADDY="true"
DRY_RUN="false"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --install-dir)
      INSTALL_DIR="${2:?Missing value for --install-dir}"
      shift 2
      ;;
    --domain)
      DOMAIN="${2:?Missing value for --domain}"
      USE_CADDY="true"
      shift 2
      ;;
    --no-caddy)
      USE_CADDY="false"
      shift
      ;;
    --dry-run)
      DRY_RUN="true"
      shift
      ;;
    -h|--help)
      sed -n '2,20p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

run_cmd() {
  if [[ "$DRY_RUN" == "true" ]]; then
    echo "[dry-run] $*"
  else
    "$@"
  fi
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "=== x402-extract-mcp Hardened Installer ==="
echo "Repo root:    ${REPO_ROOT}"
echo "Install dir:  ${INSTALL_DIR}"
echo "Service user: ${SERVICE_USER}"
echo "Caddy HTTPS:  ${USE_CADDY} (domain=${DOMAIN:-none})"
echo "Dry run:      ${DRY_RUN}"

if [[ "$DRY_RUN" != "true" && "${EUID}" -ne 0 ]]; then
  echo "ERROR: Run as root (sudo) unless passing --dry-run." >&2
  exit 1
fi

# 1. Verify 30-case Shadow Benchmark SHA-256 BEFORE installing
echo "[1/6] Verifying Shadow Benchmark SHA-256 integrity..."
(cd "${REPO_ROOT}/benchmarks" && sha256sum -c shadow_set.sha256)

# 2. Create non-login system user `x402swarm`
echo "[2/6] Ensuring system user '${SERVICE_USER}' exists..."
if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
  run_cmd useradd --system --no-create-home --shell /usr/sbin/nologin "${SERVICE_USER}"
fi

# 3. Sync code to INSTALL_DIR and lock permissions
echo "[3/6] Provisioning ${INSTALL_DIR}..."
run_cmd mkdir -p "${INSTALL_DIR}/finance"
if [[ "${REPO_ROOT}" != "${INSTALL_DIR}" ]]; then
  run_cmd rsync -a --no-owner --no-group --exclude='.venv' --exclude='.git' --exclude='.env' --exclude='finance/ledger.db*' \
    "${REPO_ROOT}/" "${INSTALL_DIR}/"
fi
run_cmd chown -R root:"${SERVICE_USER}" "${INSTALL_DIR}"
run_cmd chown -R "${SERVICE_USER}:${SERVICE_USER}" "${INSTALL_DIR}/finance"
run_cmd chmod 2770 "${INSTALL_DIR}/finance"

# 4. Lock Shadow Benchmark read-only (root:x402swarm, chmod 440)
echo "[4/6] Locking Shadow Benchmark (root:${SERVICE_USER}, chmod 440)..."
run_cmd chown root:"${SERVICE_USER}" "${INSTALL_DIR}/benchmarks/shadow_set.readonly.json" "${INSTALL_DIR}/benchmarks/shadow_set.sha256"
run_cmd chmod 440 "${INSTALL_DIR}/benchmarks/shadow_set.readonly.json" "${INSTALL_DIR}/benchmarks/shadow_set.sha256"

# 5. Provision root-only /etc/x402-treasury.env (chmod 600)
echo "[5/6] Provisioning root-only treasury env at ${TREASURY_ENV_FILE} (chmod 600)..."
if [[ "$DRY_RUN" == "true" ]]; then
  echo "[dry-run] touch ${TREASURY_ENV_FILE} && chown root:root ${TREASURY_ENV_FILE} && chmod 600 ${TREASURY_ENV_FILE}"
else
  if [[ ! -f "${TREASURY_ENV_FILE}" ]]; then
    cat <<'EOF' > "${TREASURY_ENV_FILE}"
# Root-only treasury sweep key file (chmod 600, owned by root:root).
# NEVER place SWARM_RECEIVER_PRIVATE_KEY inside /opt/x402-extract-mcp/.env.
SWARM_RECEIVER_PRIVATE_KEY=
TREASURY_COLD_WALLET_ADDRESS=
MAX_SINGLE_RUN_OUTFLOW_ATOMIC=5000000
EOF
  fi
  chown root:root "${TREASURY_ENV_FILE}"
  chmod 600 "${TREASURY_ENV_FILE}"
fi

# 6. Install systemd units & optional Caddyfile
echo "[6/6] Installing systemd units and optional Caddy config..."
for unit in "${REPO_ROOT}"/deploy/systemd/x402-*.service "${REPO_ROOT}"/deploy/systemd/x402-*.timer; do
  if [[ -f "$unit" ]]; then
    run_cmd cp "$unit" /etc/systemd/system/
  fi
done
run_cmd systemctl daemon-reload

if [[ "$USE_CADDY" == "true" ]]; then
  run_cmd mkdir -p /etc/caddy
  run_cmd cp "${REPO_ROOT}/deploy/caddy/Caddyfile" /etc/caddy/Caddyfile
  if [[ -n "$DOMAIN" ]]; then
    if [[ "$DRY_RUN" == "true" ]]; then
      echo "[dry-run] Configure X402_DOMAIN=${DOMAIN} in /etc/caddy/Caddyfile, /etc/default/caddy, and caddy.service.d/x402.conf"
    else
      sed -i "s|{\$X402_DOMAIN:extract.example.com}|{\$X402_DOMAIN:${DOMAIN}}|g" /etc/caddy/Caddyfile
      printf 'X402_DOMAIN=%s\n' "${DOMAIN}" > /etc/default/caddy
      chmod 644 /etc/default/caddy
      mkdir -p /etc/systemd/system/caddy.service.d
      cat <<'EOF' > /etc/systemd/system/caddy.service.d/x402.conf
[Service]
EnvironmentFile=-/etc/default/caddy
EOF
      systemctl daemon-reload
    fi
  else
    echo "NOTE: --domain not provided; edit X402_DOMAIN in /etc/caddy/Caddyfile before enabling Caddy."
  fi
fi

echo "=== Installation complete. Next steps: ==="
echo "  1. Create ${INSTALL_DIR}/.venv and install requirements.txt"
echo "  2. Copy ${INSTALL_DIR}/.env.example -> ${INSTALL_DIR}/.env (without SWARM_RECEIVER_PRIVATE_KEY)"
echo "  3. Run preflight: ${INSTALL_DIR}/.venv/bin/python -m server.mainnet_preflight"
echo "  4. Enable services: systemctl enable --now x402-extract-mcp.service x402-optimizer.timer x402-treasury-sweep.timer"
