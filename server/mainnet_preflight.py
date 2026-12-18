"""Phase 4 Network Profiles & Base Mainnet (eip155:8453) Preflight Validator.

Prevents silent mainnet misconfigurations (wrong USDC contract, EIP-712 domain name mismatch
between Base Sepolia "USDC" and Base Mainnet "USD Coin", burn payTo, HTTP PUBLIC_BASE_URL,
or testnet-only facilitator endpoints).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import httpx
from dotenv import load_dotenv

_EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_BURN_ADDRESSES = frozenset(
    {
        "0x0000000000000000000000000000000000000000",
        "0x000000000000000000000000000000000000dead",
    }
)


@dataclass(frozen=True)
class NetworkProfile:
    """Canonical CAIP-2 EVM network parameters for x402 v2 USDC settlement."""

    caip2: str
    name: str
    chain_id: int
    is_mainnet: bool
    usdc_contract: str
    eip712_name: str
    eip712_version: str
    default_rpc_url: str


NETWORK_PROFILES: dict[str, NetworkProfile] = {
    "eip155:84532": NetworkProfile(
        caip2="eip155:84532",
        name="Base Sepolia",
        chain_id=84532,
        is_mainnet=False,
        usdc_contract="0x036CbD53842c5426634e7929541eC2318f3dCF7e",
        eip712_name="USDC",
        eip712_version="2",
        default_rpc_url="https://sepolia.base.org",
    ),
    "eip155:8453": NetworkProfile(
        caip2="eip155:8453",
        name="Base Mainnet",
        chain_id=8453,
        is_mainnet=True,
        usdc_contract="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        eip712_name="USD Coin",
        eip712_version="2",
        default_rpc_url="https://mainnet.base.org",
    ),
}


def get_network_profile(network: str) -> NetworkProfile | None:
    return NETWORK_PROFILES.get(network.strip())


def resolve_eip712_domain(network: str) -> tuple[str, str]:
    """Return canonical USDC EIP-712 (name, version) for the target CAIP-2 network."""
    profile = get_network_profile(network)
    default_name = profile.eip712_name if profile else "USDC"
    default_version = profile.eip712_version if profile else "2"
    env_name = os.getenv("X402_USDC_EIP712_NAME", "").strip()
    env_version = os.getenv("X402_USDC_EIP712_VERSION", "").strip()
    return (env_name or default_name, env_version or default_version)


@dataclass(frozen=True)
class PreflightCheck:
    name: str
    passed: bool
    detail: str
    severity: str = "error"  # "error" or "warning"


@dataclass(frozen=True)
class PreflightReport:
    network: str
    is_mainnet: bool
    passed: bool
    checks: tuple[PreflightCheck, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "network": self.network,
            "is_mainnet": self.is_mainnet,
            "passed": self.passed,
            "checks": [
                {
                    "name": c.name,
                    "passed": c.passed,
                    "severity": c.severity,
                    "detail": c.detail,
                }
                for c in self.checks
            ],
        }


def evaluate_static_preflight(env: dict[str, str] | None = None) -> PreflightReport:
    """Validate x402 network, USDC contract, EIP-712 domain, payTo, facilitator, and HTTPS settings."""
    cfg = dict(os.environ) if env is None else env
    network = cfg.get("X402_NETWORK", "eip155:84532").strip()
    profile = get_network_profile(network)
    checks: list[PreflightCheck] = []

    if profile is None:
        checks.append(
            PreflightCheck(
                name="network_profile",
                passed=False,
                detail=f"Unsupported X402_NETWORK '{network}'. Expected one of {sorted(NETWORK_PROFILES)}.",
            )
        )
        return PreflightReport(network=network, is_mainnet=False, passed=False, checks=tuple(checks))

    checks.append(
        PreflightCheck(
            name="network_profile",
            passed=True,
            detail=f"Matched {profile.name} ({profile.caip2}, chainId={profile.chain_id}).",
        )
    )

    usdc = cfg.get("X402_USDC_CONTRACT", cfg.get("X402_ASSET", "")).strip()
    usdc_ok = usdc.lower() == profile.usdc_contract.lower()
    checks.append(
        PreflightCheck(
            name="usdc_contract",
            passed=usdc_ok,
            detail=(
                f"USDC contract matches {profile.name} ({profile.usdc_contract})."
                if usdc_ok
                else f"USDC contract '{usdc}' does not match canonical {profile.name} contract '{profile.usdc_contract}'."
            ),
        )
    )

    eip_name = cfg.get("X402_USDC_EIP712_NAME", "").strip() or profile.eip712_name
    eip_ok = eip_name == profile.eip712_name
    checks.append(
        PreflightCheck(
            name="eip712_domain_name",
            passed=eip_ok,
            detail=(
                f"EIP-712 domain name is '{eip_name}' for {profile.name}."
                if eip_ok
                else f"EIP-712 domain name '{eip_name}' mismatches {profile.name} canonical name '{profile.eip712_name}'."
            ),
        )
    )

    eip_ver = cfg.get("X402_USDC_EIP712_VERSION", "").strip() or profile.eip712_version
    eip_ver_ok = eip_ver == profile.eip712_version
    checks.append(
        PreflightCheck(
            name="eip712_domain_version",
            passed=eip_ver_ok,
            detail=(
                f"EIP-712 domain version is '{eip_ver}' for {profile.name}."
                if eip_ver_ok
                else f"EIP-712 domain version '{eip_ver}' mismatches canonical version '{profile.eip712_version}'."
            ),
        )
    )

    pay_to = cfg.get("X402_PAY_TO", cfg.get("X402_PAY_TO_ADDRESS", "")).strip()
    pay_to_ok = bool(_EVM_ADDR_RE.match(pay_to)) and pay_to.lower() not in _BURN_ADDRESSES
    checks.append(
        PreflightCheck(
            name="pay_to_address",
            passed=pay_to_ok,
            detail=(
                f"X402_PAY_TO is a valid non-burn EVM address ({pay_to})."
                if pay_to_ok
                else f"X402_PAY_TO '{pay_to}' is missing, malformed, or a burn address."
            ),
        )
    )

    facilitator = cfg.get("X402_FACILITATOR_URL", "").strip()
    fac_parsed = urlparse(facilitator)
    if profile.is_mainnet:
        is_testnet_or_local = (
            "x402.org/facilitator" in facilitator.lower()
            or fac_parsed.hostname in ("127.0.0.1", "localhost", "::1", None)
            or fac_parsed.scheme != "https"
        )
        checks.append(
            PreflightCheck(
                name="facilitator_url",
                passed=not is_testnet_or_local,
                detail=(
                    f"Production HTTPS facilitator configured ({facilitator})."
                    if not is_testnet_or_local
                    else f"Mainnet cannot use local/HTTP/testnet-only facilitator '{facilitator}'."
                ),
            )
        )
    else:
        fac_ok = fac_parsed.scheme in ("http", "https") and bool(fac_parsed.netloc)
        checks.append(
            PreflightCheck(
                name="facilitator_url",
                passed=fac_ok,
                detail=f"Testnet facilitator URL configured ({facilitator})." if fac_ok else "Invalid X402_FACILITATOR_URL.",
            )
        )

    public_url = cfg.get("PUBLIC_BASE_URL", "").strip()
    pub_parsed = urlparse(public_url)
    if profile.is_mainnet:
        pub_ok = pub_parsed.scheme == "https" and pub_parsed.hostname not in (
            "127.0.0.1",
            "localhost",
            "::1",
            None,
        )
        checks.append(
            PreflightCheck(
                name="public_base_url",
                passed=pub_ok,
                detail=(
                    f"Public HTTPS URL ready for Bazaar listing ({public_url})."
                    if pub_ok
                    else f"Mainnet PUBLIC_BASE_URL '{public_url}' must be public https:// (not localhost)."
                ),
            )
        )
    else:
        pub_ok = pub_parsed.scheme in ("http", "https") and bool(pub_parsed.netloc)
        checks.append(
            PreflightCheck(
                name="public_base_url",
                passed=pub_ok,
                detail=f"Public base URL configured ({public_url})." if pub_ok else "Invalid PUBLIC_BASE_URL.",
            )
        )

    cold_wallet = cfg.get("TREASURY_COLD_WALLET_ADDRESS", "").strip()
    if cold_wallet:
        cold_ok = (
            bool(_EVM_ADDR_RE.match(cold_wallet))
            and cold_wallet.lower() not in _BURN_ADDRESSES
            and cold_wallet.lower() != pay_to.lower()
        )
        checks.append(
            PreflightCheck(
                name="treasury_cold_wallet",
                passed=cold_ok,
                detail=(
                    f"Cold wallet ({cold_wallet}) is valid and distinct from X402_PAY_TO."
                    if cold_ok
                    else f"TREASURY_COLD_WALLET_ADDRESS '{cold_wallet}' is invalid, burn, or equals X402_PAY_TO."
                ),
            )
        )
    elif profile.is_mainnet:
        checks.append(
            PreflightCheck(
                name="treasury_cold_wallet",
                passed=False,
                severity="warning",
                detail="TREASURY_COLD_WALLET_ADDRESS is unset; owner_sweep will remain in hot wallet until set.",
            )
        )

    if profile.is_mainnet:
        allow_private = cfg.get("EXTRACTOR_ALLOW_PRIVATE_URLS", "false").strip().lower() == "true"
        checks.append(
            PreflightCheck(
                name="ssrf_protection",
                passed=not allow_private,
                detail=(
                    "SSRF protection active (EXTRACTOR_ALLOW_PRIVATE_URLS=false)."
                    if not allow_private
                    else "Mainnet must NOT set EXTRACTOR_ALLOW_PRIVATE_URLS=true."
                ),
            )
        )

        # 14-Day Base Mainnet Canary Guardrails
        raw_depth = cfg.get("A2A_MAX_DELEGATION_DEPTH", "1").strip()
        try:
            depth_int = int(raw_depth)
            depth_ok = depth_int == 1
        except ValueError:
            depth_int = -1
            depth_ok = False
        checks.append(
            PreflightCheck(
                name="a2a_delegation_depth",
                passed=depth_ok,
                detail=(
                    "A2A max_delegation_depth locked to 1 for Base Mainnet canary."
                    if depth_ok
                    else f"A2A_MAX_DELEGATION_DEPTH must be 1 on mainnet canary, got '{raw_depth}'."
                ),
            )
        )

        raw_peer_cap = cfg.get("A2A_PEER_MAX_SPEND_ATOMIC", "50000").strip()
        try:
            peer_cap_int = int(raw_peer_cap)
            peer_cap_ok = 0 < peer_cap_int <= 1_000_000
        except ValueError:
            peer_cap_int = -1
            peer_cap_ok = False
        checks.append(
            PreflightCheck(
                name="a2a_peer_spend_cap",
                passed=peer_cap_ok,
                detail=(
                    f"A2A peer spend cap active ({peer_cap_int} atomic USDC = ${peer_cap_int / 1_000_000:.4f})."
                    if peer_cap_ok
                    else f"A2A_PEER_MAX_SPEND_ATOMIC must be in (0, 1000000], got '{raw_peer_cap}'."
                ),
            )
        )

        raw_outflow_cap = cfg.get("MAX_SINGLE_RUN_OUTFLOW_ATOMIC", "5000000").strip()
        try:
            outflow_int = int(raw_outflow_cap)
            outflow_ok = 0 < outflow_int <= 50_000_000
        except ValueError:
            outflow_int = -1
            outflow_ok = False
        checks.append(
            PreflightCheck(
                name="treasury_single_run_outflow_cap",
                passed=outflow_ok,
                detail=(
                    f"Single-run treasury sweep outflow cap active ({outflow_int} atomic USDC = ${outflow_int / 1_000_000:.2f})."
                    if outflow_ok
                    else f"MAX_SINGLE_RUN_OUTFLOW_ATOMIC must be in (0, 50000000], got '{raw_outflow_cap}'."
                ),
            )
        )

        leaked_receiver_key = bool(cfg.get("SWARM_RECEIVER_PRIVATE_KEY", "").strip())
        checks.append(
            PreflightCheck(
                name="key_isolation_runtime_env",
                passed=not leaked_receiver_key,
                detail=(
                    "SWARM_RECEIVER_PRIVATE_KEY is isolated out of worker/API runtime environment."
                    if not leaked_receiver_key
                    else "SWARM_RECEIVER_PRIVATE_KEY must live strictly in root-only /etc/x402-treasury.env (chmod 600), not worker .env."
                ),
            )
        )

        is_prod_env = cfg.get("APP_ENV", "development").strip().lower() == "production"
        shadow_path = cfg.get("SHADOW_BENCHMARK_PATH", "benchmarks/shadow_set.readonly.json").strip()
        shadow_sha_path = cfg.get("SHADOW_BENCHMARK_SHA256_PATH", "").strip() or None
        if os.path.exists(shadow_path) or is_prod_env:
            checks.append(
                verify_shadow_benchmark_lock(
                    shadow_path,
                    sha256_path=shadow_sha_path,
                    require_chmod_440=is_prod_env,
                    require_root_owner=(is_prod_env and os.geteuid() == 0),
                )
            )

        treasury_file = cfg.get("TREASURY_ENV_FILE", "/etc/x402-treasury.env").strip()
        require_live_key = cfg.get("REQUIRE_LIVE_SWEEP_KEY", "false").strip().lower() == "true"
        if os.path.exists(treasury_file):
            checks.append(
                verify_treasury_env_file_permissions(
                    treasury_file,
                    require_root_owner=(is_prod_env and os.geteuid() == 0),
                )
            )
            if os.access(treasury_file, os.R_OK):
                raw_sweep_key = ""
                try:
                    with open(treasury_file, encoding="utf-8") as handle:
                        for line in handle:
                            stripped = line.strip()
                            if stripped.startswith("SWARM_RECEIVER_PRIVATE_KEY="):
                                raw_sweep_key = stripped.split("=", 1)[1].strip().strip("'\"")
                                break
                except OSError:
                    raw_sweep_key = ""
                if raw_sweep_key:
                    try:
                        from eth_account import Account

                        derived_addr = Account.from_key(raw_sweep_key).address
                        key_matches = bool(pay_to_ok) and derived_addr.lower() == pay_to.lower()
                        checks.append(
                            PreflightCheck(
                                name="treasury_key_matches_pay_to",
                                passed=key_matches,
                                detail=(
                                    f"Isolated sweep key derives to X402_PAY_TO ({derived_addr})."
                                    if key_matches
                                    else f"SWARM_RECEIVER_PRIVATE_KEY derives to {derived_addr}, mismatching X402_PAY_TO ({pay_to})."
                                ),
                            )
                        )
                    except Exception as exc:
                        checks.append(
                            PreflightCheck(
                                name="treasury_key_matches_pay_to",
                                passed=False,
                                detail=f"Invalid SWARM_RECEIVER_PRIVATE_KEY in '{treasury_file}': {exc}",
                            )
                        )
                else:
                    checks.append(
                        PreflightCheck(
                            name="treasury_key_matches_pay_to",
                            passed=not require_live_key,
                            severity="error" if require_live_key else "warning",
                            detail=(
                                f"SWARM_RECEIVER_PRIVATE_KEY is empty in '{treasury_file}'; populate matching X402_PAY_TO before --live sweeps."
                            ),
                        )
                    )
        else:
            checks.append(
                PreflightCheck(
                    name="treasury_env_permissions",
                    passed=not is_prod_env,
                    severity="error" if is_prod_env else "warning",
                    detail=f"Treasury key file '{treasury_file}' not yet provisioned on this host.",
                )
            )

        has_admin_token = bool(
            cfg.get("A2A_ADMIN_TOKEN", "").strip() or cfg.get("METRICS_AUTH_TOKEN", "").strip()
        )
        checks.append(
            PreflightCheck(
                name="operator_admin_auth",
                passed=has_admin_token,
                severity="error" if is_prod_env else "warning",
                detail=(
                    "Operator & A2A peer registration Bearer auth token configured."
                    if has_admin_token
                    else "Configure A2A_ADMIN_TOKEN and METRICS_AUTH_TOKEN before exposing production endpoints."
                ),
            )
        )

    all_errors_passed = all(c.passed for c in checks if c.severity == "error")
    return PreflightReport(
        network=profile.caip2,
        is_mainnet=profile.is_mainnet,
        passed=all_errors_passed,
        checks=tuple(checks),
    )


def verify_treasury_env_file_permissions(
    path: str = "/etc/x402-treasury.env",
    *,
    require_root_owner: bool = True,
) -> PreflightCheck:
    """Verify root-only /etc/x402-treasury.env has chmod 600 (no group/world permissions)."""
    if not os.path.exists(path):
        return PreflightCheck(
            name="treasury_env_permissions",
            passed=False,
            detail=f"Treasury key file '{path}' does not exist.",
        )
    st = os.stat(path)
    mode = st.st_mode & 0o777
    perms_ok = (mode & 0o077) == 0 and mode == 0o600
    owner_ok = (not require_root_owner) or (st.st_uid == 0)
    passed = perms_ok and owner_ok
    return PreflightCheck(
        name="treasury_env_permissions",
        passed=passed,
        detail=(
            f"Treasury key file '{path}' has safe permissions (mode={oct(mode)}, uid={st.st_uid})."
            if passed
            else f"Unsafe treasury key file '{path}' (mode={oct(mode)}, uid={st.st_uid}; expected 0o600 owned by root)."
        ),
    )


def verify_shadow_benchmark_lock(
    benchmark_path: str = "benchmarks/shadow_set.readonly.json",
    *,
    sha256_path: str | None = None,
    require_chmod_440: bool = False,
    require_root_owner: bool = False,
) -> PreflightCheck:
    """Verify shadow_set.readonly.json SHA-256 integrity and optional root:x402swarm chmod 440 lock."""
    from swarm.optimizer import verify_shadow_benchmark_integrity

    ok, detail = verify_shadow_benchmark_integrity(benchmark_path, sha256_path=sha256_path)
    if not ok:
        return PreflightCheck(
            name="shadow_benchmark_lock",
            passed=False,
            detail=detail,
        )

    st = os.stat(benchmark_path)
    mode = st.st_mode & 0o777
    mode_ok = (not require_chmod_440) or (mode == 0o440)
    owner_ok = (not require_root_owner) or (st.st_uid == 0)
    passed = mode_ok and owner_ok
    return PreflightCheck(
        name="shadow_benchmark_lock",
        passed=passed,
        detail=(
            f"Shadow benchmark SHA-256 verified ({detail[:16]}..., mode={oct(mode)}, uid={st.st_uid})."
            if passed
            else f"Shadow benchmark lock failed for '{benchmark_path}' (mode={oct(mode)}, uid={st.st_uid}; expected 0o440 owned by root)."
        ),
    )


async def run_live_network_preflight(
    env: dict[str, str] | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> PreflightReport:
    """Run static preflight plus live RPC eth_chainId and facilitator /supported verification."""
    cfg = dict(os.environ) if env is None else env
    static_report = evaluate_static_preflight(cfg)
    checks = list(static_report.checks)
    profile = get_network_profile(static_report.network)
    if profile is None:
        return static_report

    rpc_url = cfg.get("BASE_RPC_URL", profile.default_rpc_url).strip()
    facilitator = cfg.get("X402_FACILITATOR_URL", "").strip().rstrip("/")
    api_key = cfg.get("X402_FACILITATOR_API_KEY", "").strip()
    fac_headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}

    async def _run_with_client(client: httpx.AsyncClient) -> None:
        # 1. Verify RPC chainId matches target network
        try:
            r_rpc = await client.post(
                rpc_url,
                json={"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []},
                timeout=15.0,
            )
            r_rpc.raise_for_status()
            got_chain = int(r_rpc.json()["result"], 16)
            checks.append(
                PreflightCheck(
                    name="rpc_chain_id",
                    passed=(got_chain == profile.chain_id),
                    detail=f"RPC returned chainId={got_chain} (expected {profile.chain_id}).",
                )
            )
        except Exception as exc:
            checks.append(PreflightCheck(name="rpc_chain_id", passed=False, detail=f"RPC check failed: {exc}"))

        # 2. Verify facilitator /supported advertises x402Version=2, scheme=exact, network=<caip2>
        try:
            r_fac = await client.get(f"{facilitator}/supported", headers=fac_headers, timeout=15.0)
            r_fac.raise_for_status()
            kinds = r_fac.json().get("kinds", [])
            supported = any(
                k.get("x402Version") == 2 and k.get("scheme") == "exact" and k.get("network") == profile.caip2
                for k in kinds
            )
            checks.append(
                PreflightCheck(
                    name="facilitator_supported",
                    passed=supported,
                    detail=(
                        f"Facilitator advertises x402 v2 exact on {profile.caip2}."
                        if supported
                        else f"Facilitator {facilitator} does NOT advertise x402 v2 exact on {profile.caip2}."
                    ),
                )
            )
        except Exception as exc:
            checks.append(
                PreflightCheck(name="facilitator_supported", passed=False, detail=f"Facilitator check failed: {exc}")
            )

    if http_client is not None:
        await _run_with_client(http_client)
    else:
        async with httpx.AsyncClient() as owned:
            await _run_with_client(owned)

    passed = all(c.passed for c in checks if c.severity == "error")
    return PreflightReport(
        network=profile.caip2,
        is_mainnet=profile.is_mainnet,
        passed=passed,
        checks=tuple(checks),
    )


def _cli() -> int:
    load_dotenv()
    parser = argparse.ArgumentParser(description="Phase 4 x402 Base Mainnet / Testnet Preflight Validator")
    parser.add_argument("--check-network", action="store_true", help="Also verify live RPC chainId and facilitator /supported")
    args = parser.parse_args()

    if args.check_network:
        report = asyncio.run(run_live_network_preflight())
    else:
        report = evaluate_static_preflight()
    print(json.dumps(report.as_dict(), indent=2))
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(_cli())
