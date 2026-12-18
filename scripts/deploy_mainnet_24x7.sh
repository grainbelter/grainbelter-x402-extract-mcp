#!/usr/bin/env bash
# =============================================================================
# x402-extract-mcp Turnkey 24/7 Base Mainnet (eip155:8453) Always-On Installer
#
# Provisions an Ubuntu 24.04 VPS end-to-end for unattended 24/7 operation:
#   1. Installs OS packages, Caddy (automatic Let's Encrypt HTTPS), and Ollama
#   2. Pulls Tier 1 local model (qwen2.5:3b) under ollama.service
#   3. Auto-detects <public-ip>.sslip.io HTTPS domain if --domain is omitted
#   4. Runs scripts/install_phase1.sh (x402swarm user, chmod 440 benchmark,
#      root-only /etc/x402-treasury.env chmod 600, systemd services/timers)
#   5. Builds /opt/x402-extract-mcp/.venv and installs requirements.txt
#   6. Generates production Base Mainnet /opt/x402-extract-mcp/.env (chmod 640)
#   7. Runs 18-check live Base Mainnet preflight (server.mainnet_preflight)
#   8. Enables & starts Caddy, x402-extract-mcp, optimizer timer, and sweep timer
#
# Usage:
#   sudo ./scripts/deploy_mainnet_24x7.sh \
#     --domain mcp.example.com \
#     --pay-to 0xYourHotOperationalWalletAddress \
#     --cold-wallet 0xYourColdStorageWalletAddress \
#     --enable-live-sweeps
#
#   # Or without a custom domain (auto-provisions https://<ip-dashed>.sslip.io):
#   sudo ./scripts/deploy_mainnet_24x7.sh --auto-sslip --enable-live-sweeps
# =============================================================================
set -euo pipefail

INSTALL_DIR="/opt/x402-extract-mcp"
TREASURY_ENV_FILE="/etc/x402-treasury.env"
SERVICE_USER="x402swarm"
DOMAIN=""
AUTO_SSLIP="false"
PAY_TO=""
COLD_WALLET=""
OLLAMA_MODEL="qwen2.5:3b"
ENABLE_LIVE_SWEEPS="false"
DRY_RUN="false"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain)
      DOMAIN="${2:?Missing value for --domain}"
      shift 2
      ;;
    --auto-sslip)
      AUTO_SSLIP="true"
      shift
      ;;
    --pay-to)
      PAY_TO="${2:?Missing value for --pay-to}"
      shift 2
      ;;
    --cold-wallet)
      COLD_WALLET="${2:?Missing value for --cold-wallet}"
      shift 2
      ;;
    --ollama-model)
      OLLAMA_MODEL="${2:?Missing value for --ollama-model}"
      shift 2
      ;;
    --enable-live-sweeps)
      ENABLE_LIVE_SWEEPS="true"
      shift
      ;;
    --install-dir)
      INSTALL_DIR="${2:?Missing value for --install-dir}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN="true"
      shift
      ;;
    -h|--help)
      sed -n '2,28p' "$0"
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

if [[ "$DRY_RUN" != "true" && "${EUID}" -ne 0 ]]; then
  echo "ERROR: Run as root (sudo) unless passing --dry-run." >&2
  exit 1
fi

# Resolve domain (custom --domain or automatic <ip-dashed>.sslip.io)
if [[ -z "$DOMAIN" ]]; then
  if [[ "$AUTO_SSLIP" == "true" ]]; then
    if [[ "$DRY_RUN" == "true" ]]; then
      DOMAIN="203-0-113-10.sslip.io"
    else
      PUB_IPV4="$(curl -4 -fsSL https://api.ipify.org || curl -4 -fsSL https://ifconfig.me)"
      if [[ ! "$PUB_IPV4" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        echo "ERROR: Could not auto-detect public IPv4 (got '${PUB_IPV4}'). Pass --domain <fqdn>." >&2
        exit 1
      fi
      DOMAIN="${PUB_IPV4//./-}.sslip.io"
    fi
  else
    echo "ERROR: Provide --domain <fqdn> or --auto-sslip." >&2
    exit 1
  fi
fi

if [[ -z "$PAY_TO" ]]; then
  echo "ERROR: Provide --pay-to <0xHotOperationalWalletAddress>." >&2
  exit 1
fi

if [[ -z "$COLD_WALLET" ]]; then
  echo "ERROR: Provide --cold-wallet <0xColdSweepWalletAddress>." >&2
  exit 1
fi

echo "=== x402-extract-mcp 24/7 Base Mainnet Provisioner ==="
echo "Domain:       https://${DOMAIN}"
echo "Hot Wallet:   ${PAY_TO}"
echo "Sweep Wallet: ${COLD_WALLET}"
echo "Live Sweeps:  ${ENABLE_LIVE_SWEEPS}"
echo "Dry Run:      ${DRY_RUN}"

# 1. OS packages + Caddy
echo "[1/8] Installing system dependencies and Caddy..."
if [[ "$DRY_RUN" == "true" ]]; then
  echo "[dry-run] apt-get update && apt-get install -y python3 python3-venv python3-pip rsync jq curl caddy"
else
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq python3 python3-venv python3-pip rsync jq curl ca-certificates gnupg
  if ! command -v caddy >/dev/null 2>&1; then
    apt-get install -y -qq debian-keyring debian-archive-keyring apt-transport-https
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg --yes
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
    apt-get update -qq
    apt-get install -y -qq caddy
  fi
fi

# 2. Ollama + Tier 1 model
echo "[2/8] Ensuring Ollama and Tier 1 model (${OLLAMA_MODEL}) are ready..."
if [[ "$DRY_RUN" == "true" ]]; then
  echo "[dry-run] install ollama && systemctl enable --now ollama && ollama pull ${OLLAMA_MODEL}"
else
  if ! command -v ollama >/dev/null 2>&1; then
    curl -fsSL https://ollama.com/install.sh | sh
  fi
  systemctl enable --now ollama
  for _ in $(seq 1 15); do
    curl -fsSL http://127.0.0.1:11434/api/tags >/dev/null 2>&1 && break
    sleep 1
  done
  ollama pull "${OLLAMA_MODEL}"
fi

# 3. Hardened privilege isolation & systemd units via install_phase1.sh
echo "[3/8] Running hardened privilege & benchmark installer..."
if [[ "$DRY_RUN" == "true" ]]; then
  "${SCRIPT_DIR}/install_phase1.sh" --install-dir "${INSTALL_DIR}" --domain "${DOMAIN}" --dry-run
else
  "${SCRIPT_DIR}/install_phase1.sh" --install-dir "${INSTALL_DIR}" --domain "${DOMAIN}"
fi

# 4. Python virtualenv & dependencies
echo "[4/8] Provisioning Python virtualenv at ${INSTALL_DIR}/.venv..."
if [[ "$DRY_RUN" == "true" ]]; then
  echo "[dry-run] python3 -m venv ${INSTALL_DIR}/.venv && ${INSTALL_DIR}/.venv/bin/pip install -r ${INSTALL_DIR}/requirements.txt"
else
  python3 -m venv "${INSTALL_DIR}/.venv"
  "${INSTALL_DIR}/.venv/bin/pip" install --quiet --upgrade pip
  "${INSTALL_DIR}/.venv/bin/pip" install --quiet -r "${INSTALL_DIR}/requirements.txt"
  chown -R root:"${SERVICE_USER}" "${INSTALL_DIR}/.venv"
fi

# 5. Production Base Mainnet .env (strictly WITHOUT SWARM_RECEIVER_PRIVATE_KEY)
echo "[5/8] Writing Base Mainnet production ${INSTALL_DIR}/.env (chmod 640)..."
if [[ "$DRY_RUN" == "true" ]]; then
  echo "[dry-run] write ${INSTALL_DIR}/.env (eip155:8453, https://${DOMAIN}, APP_ENV=production)"
else
  EXISTING_METRICS_TOKEN=""
  EXISTING_A2A_TOKEN=""
  if [[ -f "${INSTALL_DIR}/.env" ]]; then
    EXISTING_METRICS_TOKEN="$(grep -E '^METRICS_AUTH_TOKEN=' "${INSTALL_DIR}/.env" | cut -d= -f2- || true)"
    EXISTING_A2A_TOKEN="$(grep -E '^A2A_ADMIN_TOKEN=' "${INSTALL_DIR}/.env" | cut -d= -f2- || true)"
  fi
  METRICS_TOKEN="${EXISTING_METRICS_TOKEN:-$(python3 -c 'import secrets; print(secrets.token_hex(32))')}"
  A2A_TOKEN="${EXISTING_A2A_TOKEN:-$(python3 -c 'import secrets; print(secrets.token_hex(32))')}"

  cat <<EOF > "${INSTALL_DIR}/.env"
APP_ENV=production
SWARM_STAGE=4
HOST=127.0.0.1
PORT=8000
PUBLIC_BASE_URL=https://${DOMAIN}

# Base Mainnet (eip155:8453)
X402_NETWORK=eip155:8453
X402_USDC_CONTRACT=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913
X402_USDC_EIP712_NAME=USD Coin
X402_USDC_EIP712_VERSION=2
BASE_RPC_URL=https://mainnet.base.org
X402_FACILITATOR_URL=https://facilitator.payai.network
X402_PAY_TO=${PAY_TO}
TREASURY_COLD_WALLET_ADDRESS=${COLD_WALLET}
TREASURY_ENV_FILE=${TREASURY_ENV_FILE}
MAX_SINGLE_RUN_OUTFLOW_ATOMIC=5000000

# Security, Ollama & Canary Caps
EXTRACTOR_ALLOW_PRIVATE_URLS=false
OLLAMA_BASE_URL=http://127.0.0.1:11434
OLLAMA_MODEL=${OLLAMA_MODEL}
OLLAMA_MAX_CONCURRENCY=1
OLLAMA_QUEUE_TIMEOUT_SECONDS=15.0
RESULT_CACHE_TTL_SECONDS=300
A2A_MAX_DELEGATION_DEPTH=1
A2A_PEER_MAX_SPEND_ATOMIC=50000
A2A_ARBITRAGE_MULTIPLIER=1.35
A2A_MIN_SPREAD_ATOMIC=2000

# Persistent paths inside ReadWritePaths=/opt/x402-extract-mcp/finance
LEDGER_DB_PATH=${INSTALL_DIR}/finance/ledger.db
AGENT_CARD_SIGNING_KEY_PATH=${INSTALL_DIR}/finance/agent_card_es256.pem
SHADOW_BENCHMARK_PATH=${INSTALL_DIR}/benchmarks/shadow_set.readonly.json

# Operator & A2A Admin Auth
METRICS_AUTH_TOKEN=${METRICS_TOKEN}
A2A_ADMIN_TOKEN=${A2A_TOKEN}
EOF
  chown root:"${SERVICE_USER}" "${INSTALL_DIR}/.env"
  chmod 640 "${INSTALL_DIR}/.env"
fi

# 6. Sync cold wallet & outflow cap into root-only /etc/x402-treasury.env (chmod 600)
echo "[6/8] Configuring root-only ${TREASURY_ENV_FILE} (chmod 600)..."
if [[ "$DRY_RUN" == "true" ]]; then
  echo "[dry-run] update TREASURY_COLD_WALLET_ADDRESS=${COLD_WALLET} in ${TREASURY_ENV_FILE}"
else
  EXISTING_PRIV_KEY="$(grep -E '^SWARM_RECEIVER_PRIVATE_KEY=' "${TREASURY_ENV_FILE}" 2>/dev/null | cut -d= -f2- || true)"
  cat <<EOF > "${TREASURY_ENV_FILE}"
# Root-only treasury sweep key file (chmod 600, owned by root:root).
SWARM_RECEIVER_PRIVATE_KEY=${EXISTING_PRIV_KEY}
TREASURY_COLD_WALLET_ADDRESS=${COLD_WALLET}
MAX_SINGLE_RUN_OUTFLOW_ATOMIC=5000000
EOF
  chown root:root "${TREASURY_ENV_FILE}"
  chmod 600 "${TREASURY_ENV_FILE}"

  if [[ "$ENABLE_LIVE_SWEEPS" == "true" ]]; then
    if [[ -z "${EXISTING_PRIV_KEY}" ]]; then
      echo "ERROR: --enable-live-sweeps requires SWARM_RECEIVER_PRIVATE_KEY to be populated in ${TREASURY_ENV_FILE}." >&2
      exit 1
    fi
    "${INSTALL_DIR}/.venv/bin/python" -c '
import os, sys
from eth_account import Account
expected = sys.argv[1].strip().lower()
env_file = sys.argv[2]
key = ""
with open(env_file, encoding="utf-8") as f:
    for line in f:
        if line.strip().startswith("SWARM_RECEIVER_PRIVATE_KEY="):
            key = line.strip().split("=", 1)[1].strip().strip("\x27\"")
            break
derived = Account.from_key(key).address.lower()
if derived != expected:
    raise SystemExit(f"ERROR: SWARM_RECEIVER_PRIVATE_KEY derives to {derived}, expected X402_PAY_TO {expected}")
' "${PAY_TO}" "${TREASURY_ENV_FILE}"
    mkdir -p /etc/systemd/system/x402-treasury-sweep.service.d
    cat <<EOF > /etc/systemd/system/x402-treasury-sweep.service.d/live.conf
[Service]
ExecStart=
ExecStart=${INSTALL_DIR}/.venv/bin/python -m finance.treasury_sweep --live --sweep-referrals
EOF
    systemctl daemon-reload
  fi
fi

# 7. Run live Base Mainnet preflight
echo "[7/8] Running live Base Mainnet preflight..."
if [[ "$DRY_RUN" == "true" ]]; then
  echo "[dry-run] (cd ${INSTALL_DIR} && ${INSTALL_DIR}/.venv/bin/python -m server.mainnet_preflight --check-network)"
else
  (cd "${INSTALL_DIR}" && REQUIRE_LIVE_SWEEP_KEY="${ENABLE_LIVE_SWEEPS}" "${INSTALL_DIR}/.venv/bin/python" -m server.mainnet_preflight --check-network)
fi

# 8. Enable & start 24/7 services and timers
echo "[8/8] Enabling and starting 24/7 systemd services, timers, and Caddy HTTPS..."
if [[ "$DRY_RUN" == "true" ]]; then
  echo "[dry-run] systemctl enable --now x402-extract-mcp.service x402-optimizer.timer x402-treasury-sweep.timer x402-horizon-scout.timer x402-market-intel.timer x402-growth-strategist.timer x402-watchdog.timer caddy.service"
else
  systemctl enable --now x402-extract-mcp.service x402-optimizer.timer x402-treasury-sweep.timer x402-horizon-scout.timer x402-market-intel.timer x402-growth-strategist.timer x402-watchdog.timer
  systemctl enable --now caddy.service
  systemctl reload-or-restart caddy.service
  systemctl restart x402-extract-mcp.service
  systemctl start x402-horizon-scout.service || true
  systemctl start x402-market-intel.service || true
  systemctl start x402-growth-strategist.service || true
  systemctl start x402-watchdog.service || true
  echo ""
  echo "=============================================================================="
  echo "x402-extract-mcp is LIVE 24/7 on Base Mainnet (eip155:8453)!"
  echo "  Public Base URL : https://${DOMAIN}"
  echo "  Health Check    : https://${DOMAIN}/health"
  echo "  x402 Discovery  : https://${DOMAIN}/.well-known/x402.json"
  echo "  A2A Agent Card  : https://${DOMAIN}/.well-known/agent.json"
  echo "  MCP Endpoint    : https://${DOMAIN}/mcp"
  echo "  Status CLI      : sudo -u ${SERVICE_USER} ${INSTALL_DIR}/.venv/bin/python ${INSTALL_DIR}/scripts/swarm_status.py"
  echo "=============================================================================="
fi
