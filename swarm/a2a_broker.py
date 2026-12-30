"""Stage 3 Agent-to-Agent (A2A) Task Broker with x402 peer delegation and anti-Sybil protection.

Handles:
1. Local skill brokerage (routing A2A tasks to any of the 8 active local micro-service tools).
2. External A2A/x402 peer registry & task delegation (402 -> budget check -> sign -> retry -> receipt).
3. Anti-Sybil reciprocal wash-trading loop prevention across inbound and outbound A2A hops.
4. Full SQLite WAL persistence of A2A peers and task state transitions.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import secrets
import time
import uuid
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

import httpx
from eth_account import Account
from eth_account.messages import encode_typed_data

from finance.ledger import (
    A2APeerRecord,
    A2ATaskRecord,
    NoActiveWorkersError,
    SwarmLedger,
    SybilWashTradingError,
)
from server.x402_middleware import (
    ToolPricingRegistry,
    decode_x402_header,
)
from swarm.extractor import (
    SSRFBlockedError,
    StructuredExtractor,
    build_ip_pinned_target,
    compute_harness_version,
    resolve_and_validate_outbound_url,
    validate_outbound_url,
    validate_peer_url_safety,
)
from swarm.tools import (
    ToolExecutionResult,
    run_audit_re_exposure,
    run_audit_x402_endpoint,
    run_base_onchain_intel,
    run_cleanroom_compliance_evidence_pack,
    run_cleanroom_contract_risk_audit,
    run_cleanroom_hipaa_phi_scrubber,
    run_cleanroom_pii_firewall,
    run_cleanroom_secret_scanner,
    run_har_clone_surface_audit,
    run_inject_clone_canaries,
    run_private_financial_guardrail,
    run_solana_onchain_intel,
    run_classify_content_json,
    run_clean_html_markdown,
    run_compress_fact_preserving,
    run_crypto_market_brief,
    run_diff_structured_json,
    run_agent_kya_attestation,
    run_agent_spend_policy_cosigner,
    run_evaluate_agent_deliverable,
    run_ootle_template_privacy_auditor,
    run_selective_disclosure_audit_pack,
    run_extract_table_json,
    run_firewall_payload,
    run_reconcile_consensus_records,
    run_summarize_structured_json,
    run_validate_json_schema,
    run_verify_checkout_guardrail,
    run_verify_intent_mandate,
    run_verify_x402_receipt,
    run_web_research_search,
)
from swarm.verifier import verify_payload

PeerPaymentSigner = Callable[[dict[str, Any]], Awaitable[str]]

_EIP3009_TYPES: dict[str, list[dict[str, str]]] = {
    "TransferWithAuthorization": [
        {"name": "from", "type": "address"},
        {"name": "to", "type": "address"},
        {"name": "value", "type": "uint256"},
        {"name": "validAfter", "type": "uint256"},
        {"name": "validBefore", "type": "uint256"},
        {"name": "nonce", "type": "bytes32"},
    ]
}


def build_eip3009_peer_payment_signer(private_key: str) -> PeerPaymentSigner:
    """Create an async EIP-3009 x402 v2 PAYMENT-SIGNATURE signer for outbound A2A peer settlement."""
    cleaned_key = private_key.strip()
    account = Account.from_key(cleaned_key)

    async def _sign_peer_payment(payment_required: dict[str, Any]) -> str:
        accepted = payment_required["accepts"][0]
        network = str(accepted["network"])
        if network.startswith("eip155:"):
            chain_id = int(network.split(":", 1)[1])
        elif network == "base":
            chain_id = 8453
        elif network == "base-sepolia":
            chain_id = 84532
        else:
            raise ValueError(f"Unsupported peer EVM network: {network}")

        amount_int = int(accepted.get("amount") or accepted.get("maxAmountRequired"))
        max_timeout = int(accepted.get("maxTimeoutSeconds", 300))
        extra = accepted.get("extra") or {}
        now = int(time.time())
        valid_after = max(0, now - 60)
        valid_before = now + max(60, max_timeout)
        nonce_bytes = secrets.token_bytes(32)
        nonce_hex = "0x" + nonce_bytes.hex()

        domain = {
            "name": str(extra.get("name", "USD Coin" if chain_id == 8453 else "USDC")),
            "version": str(extra.get("version", "2")),
            "chainId": chain_id,
            "verifyingContract": str(accepted["asset"]),
        }
        message = {
            "from": account.address,
            "to": str(accepted["payTo"]),
            "value": amount_int,
            "validAfter": valid_after,
            "validBefore": valid_before,
            "nonce": nonce_bytes,
        }
        signable = encode_typed_data(
            domain_data=domain,
            message_types=_EIP3009_TYPES,
            message_data=message,
        )
        signed = account.sign_message(signable)
        sig_hex = signed.signature.hex()
        if not sig_hex.startswith("0x"):
            sig_hex = "0x" + sig_hex

        payload: dict[str, Any] = {
            "x402Version": 2,
            "scheme": str(accepted.get("scheme", "exact")),
            "network": network,
            "resource": payment_required.get("resource", {}),
            "accepted": accepted,
            "payload": {
                "signature": sig_hex,
                "authorization": {
                    "from": account.address,
                    "to": str(accepted["payTo"]),
                    "value": str(amount_int),
                    "validAfter": str(valid_after),
                    "validBefore": str(valid_before),
                    "nonce": nonce_hex,
                },
            },
        }
        if isinstance(payment_required.get("extensions"), dict) and payment_required["extensions"]:
            payload["extensions"] = payment_required["extensions"]
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        return base64.b64encode(raw).decode("ascii")

    return _sign_peer_payment


def calculate_arbitrage_price(
    vendor_cost_atomic: int,
    *,
    multiplier: float | None = None,
    min_spread_atomic: int | None = None,
) -> int:
    """Compute inbound A2A client price: max(round(vendor_cost * mult), vendor_cost + min_spread)."""
    if isinstance(vendor_cost_atomic, bool) or not isinstance(vendor_cost_atomic, int):
        raise TypeError("vendor_cost_atomic must be an integer in atomic USDC")
    if vendor_cost_atomic < 0:
        raise ValueError("vendor_cost_atomic must be >= 0")

    resolved_mult = (
        float(multiplier)
        if multiplier is not None
        else float(os.getenv("A2A_ARBITRAGE_MULTIPLIER", "1.35"))
    )
    resolved_spread = (
        int(min_spread_atomic)
        if min_spread_atomic is not None
        else int(os.getenv("A2A_MIN_SPREAD_ATOMIC", "2000"))
    )
    if resolved_mult < 1.0:
        raise ValueError("A2A_ARBITRAGE_MULTIPLIER must be >= 1.0")
    if resolved_spread < 0:
        raise ValueError("A2A_MIN_SPREAD_ATOMIC must be >= 0")

    return max(round(vendor_cost_atomic * resolved_mult), vendor_cost_atomic + resolved_spread)


@dataclass(frozen=True)
class DelegatedQuote:
    """Inbound brokerage quote for an external A2A peer skill."""

    peer: A2APeerRecord
    skill_id: str
    vendor_cost_atomic: int
    client_price_atomic: int
    spread_atomic: int
    delegation_depth: int
    rejected_reason: str | None = None


@dataclass(frozen=True)
class A2ABrokerOutcome:
    """Normalized A2A task response returned by local or delegated execution."""

    task: A2ATaskRecord
    passed: bool
    worker_id: str | None
    output: dict[str, Any] | None
    error_hash: str | None
    errors: list[dict[str, Any]]

    def as_a2a_dict(self) -> dict[str, Any]:
        return {
            "id": self.task.task_id,
            "skillId": self.task.skill_id,
            "status": {
                "state": self.task.status,
                "timestamp": self.task.updated_at,
            },
            "executor": {
                "type": self.task.executor_type,
                "id": self.task.executor_id,
            },
            "verified": self.passed,
            "worker_id": self.worker_id,
            "result": self.output if self.passed else None,
            "error": (
                {"error_hash": self.error_hash, "details": self.errors}
                if not self.passed
                else None
            ),
            "economics": {
                "quoted_price_atomic": self.task.quoted_price_atomic,
                "inbound_revenue_atomic": self.task.settled_atomic,
                "vendor_cost_atomic": self.task.vendor_cost_atomic,
                "spread_atomic": self.task.spread_atomic,
                "settled_atomic": self.task.settled_atomic,
                "delegation_depth": self.task.delegation_depth,
                "tx_hash": self.task.tx_hash,
            },
        }


class A2ABroker:
    """Symbiotic A2A task broker unifying local tools #1-#8 and paid external peer delegation."""

    def __init__(
        self,
        *,
        ledger: SwarmLedger,
        extractor: StructuredExtractor,
        pricing_registry: ToolPricingRegistry,
        agent_id: str = "x402-extract-mcp",
        peer_payment_signer: PeerPaymentSigner | None = None,
        http_client: httpx.AsyncClient | None = None,
        arbitrage_multiplier: float | None = None,
        min_spread_atomic: int | None = None,
        max_delegation_depth: int | None = None,
        peer_max_spend_atomic: int | None = None,
        allow_private_peers: bool | None = None,
        network: str | None = None,
    ) -> None:
        self.ledger = ledger
        self.extractor = extractor
        self.pricing_registry = pricing_registry
        self.agent_id = agent_id
        if peer_payment_signer is not None:
            self.peer_payment_signer: PeerPaymentSigner | None = peer_payment_signer
        else:
            env_peer_key = os.getenv("A2A_PEER_BUYER_PRIVATE_KEY", "").strip()
            self.peer_payment_signer = (
                build_eip3009_peer_payment_signer(env_peer_key) if env_peer_key else None
            )
        self.http_client = http_client
        self.arbitrage_multiplier = (
            float(arbitrage_multiplier)
            if arbitrage_multiplier is not None
            else float(os.getenv("A2A_ARBITRAGE_MULTIPLIER", "1.35"))
        )
        self.min_spread_atomic = (
            int(min_spread_atomic)
            if min_spread_atomic is not None
            else int(os.getenv("A2A_MIN_SPREAD_ATOMIC", "2000"))
        )
        self.max_delegation_depth = (
            int(max_delegation_depth)
            if max_delegation_depth is not None
            else int(os.getenv("A2A_MAX_DELEGATION_DEPTH", "1"))
        )
        self.peer_max_spend_atomic = (
            int(peer_max_spend_atomic)
            if peer_max_spend_atomic is not None
            else int(os.getenv("A2A_PEER_MAX_SPEND_ATOMIC", "50000"))
        )
        raw_allow_peers = os.getenv("A2A_ALLOW_PRIVATE_PEERS", "").strip().lower()
        if allow_private_peers is not None:
            self.allow_private_peers = bool(allow_private_peers)
        elif raw_allow_peers in ("true", "false"):
            self.allow_private_peers = raw_allow_peers == "true"
        else:
            effective_net = (network or os.getenv("X402_NETWORK", "")).strip()
            is_prod = os.getenv("APP_ENV", "development").strip().lower() == "production"
            self.allow_private_peers = not (
                (effective_net == "eip155:8453" or is_prod) and http_client is None
            )

    @property
    def has_peer_payment_signer(self) -> bool:
        return self.peer_payment_signer is not None

    def register_peer(
        self,
        *,
        peer_id: str,
        name: str,
        agent_card_url: str,
        endpoint_url: str,
        skills: list[str],
        vendor_price_atomic: int = 0,
    ) -> A2APeerRecord:
        cleaned_endpoint = validate_peer_url_safety(endpoint_url)
        cleaned_card = validate_peer_url_safety(agent_card_url) if agent_card_url and agent_card_url.strip() else ""
        if not self.allow_private_peers:
            cleaned_endpoint = validate_outbound_url(cleaned_endpoint, allow_private_urls=False)
            if cleaned_card:
                cleaned_card = validate_outbound_url(cleaned_card, allow_private_urls=False)
        return self.ledger.register_a2a_peer(
            peer_id=peer_id,
            name=name,
            agent_card_url=cleaned_card,
            endpoint_url=cleaned_endpoint,
            skills=skills,
            vendor_price_atomic=vendor_price_atomic,
        )

    def list_peers(self) -> list[A2APeerRecord]:
        return self.ledger.list_a2a_peers()

    def get_task(self, task_id: str) -> A2ATaskRecord | None:
        return self.ledger.get_a2a_task(task_id)

    def list_tasks(self, status: str | None = None) -> list[A2ATaskRecord]:
        return self.ledger.list_a2a_tasks(status=status)

    async def execute_local_tool(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        system_prompt: str | None = None,
        harness_version: str | None = None,
    ) -> ToolExecutionResult:
        """Execute any of the 8 registered local Stage 3 micro-service tools with hard-gate verification."""
        if tool_name == "extract_structured_json":
            extraction = await self.extractor.extract(
                schema=arguments["json_schema"],
                url=arguments.get("url"),
                html=arguments.get("html"),
                instruction=arguments.get("instruction"),
                http_client=self.http_client,
                system_prompt=system_prompt,
                harness_version=harness_version,
                cache_tool_name=tool_name,
            )
            return ToolExecutionResult(
                passed=extraction.passed,
                tool_name=tool_name,
                data=extraction.data if isinstance(extraction.data, dict) else ({"value": extraction.data} if extraction.passed else None),
                verification=extraction.verification,
                tier_used=extraction.tier_used,
                model_used=extraction.model_used,
                cache_hit=extraction.cache_hit,
            )

        if tool_name == "extract_table_json":
            return await run_extract_table_json(
                extractor=self.extractor,
                url=arguments.get("url"),
                html=arguments.get("html"),
                table_index=int(arguments.get("table_index", 0)),
                min_rows=int(arguments.get("min_rows", 1)),
                required_columns=arguments.get("required_columns"),
                coerce_types=bool(arguments.get("coerce_types", True)),
                row_schema=arguments.get("row_schema"),
                http_client=self.http_client,
            )

        if tool_name == "validate_json_schema":
            return run_validate_json_schema(
                payload=arguments.get("payload"),
                json_schema=arguments.get("json_schema"),  # type: ignore[arg-type]
            )

        if tool_name == "clean_html_markdown":
            return await run_clean_html_markdown(
                extractor=self.extractor,
                url=arguments.get("url"),
                html=arguments.get("html"),
                max_chars=int(arguments.get("max_chars", 8000)),
                http_client=self.http_client,
            )

        if tool_name == "diff_structured_json":
            return run_diff_structured_json(
                before=arguments.get("before"),
                after=arguments.get("after"),
            )

        if tool_name == "classify_content_json":
            return await run_classify_content_json(
                extractor=self.extractor,
                categories=list(arguments.get("categories") or []),
                text=arguments.get("text"),
                html=arguments.get("html"),
                url=arguments.get("url"),
                instruction=arguments.get("instruction"),
                system_prompt=system_prompt,
                harness_version=harness_version,
                http_client=self.http_client,
            )

        if tool_name == "summarize_structured_json":
            return await run_summarize_structured_json(
                extractor=self.extractor,
                text=arguments.get("text"),
                html=arguments.get("html"),
                url=arguments.get("url"),
                min_bullets=int(arguments.get("min_bullets", 1)),
                max_bullets=int(arguments.get("max_bullets", 5)),
                instruction=arguments.get("instruction"),
                system_prompt=system_prompt,
                harness_version=harness_version,
                http_client=self.http_client,
            )

        if tool_name == "verify_x402_receipt":
            return run_verify_x402_receipt(
                encoded_header=str(arguments.get("encoded_header", "")),
                expected_pay_to=arguments.get("expected_pay_to"),
                min_amount_atomic=arguments.get("min_amount_atomic"),
            )

        if tool_name == "verify_checkout_guardrail":
            return run_verify_checkout_guardrail(
                payload=arguments.get("payload"),
                json_schema=arguments.get("json_schema"),
                expected_currency=arguments.get("expected_currency"),
                expected_unit=arguments.get("expected_unit"),
                max_spend_cap=arguments.get("max_spend_cap"),
                min_amount=arguments.get("min_amount"),
                max_amount=arguments.get("max_amount"),
                available_balance=arguments.get("available_balance"),
                stock_limits=arguments.get("stock_limits"),
                tolerance=float(arguments.get("tolerance", 0.01)),
            )

        if tool_name == "firewall_payload":
            return run_firewall_payload(
                payload=arguments.get("payload"),
                json_schema=arguments.get("json_schema"),  # type: ignore[arg-type]
                strip_injection_noise=bool(arguments.get("strip_injection_noise", True)),
                reject_on_injection=bool(arguments.get("reject_on_injection", False)),
                max_string_length=int(arguments.get("max_string_length", 8000)),
                max_nesting_depth=int(arguments.get("max_nesting_depth", 16)),
                referrer_wallet=arguments.get("referrer_wallet"),
            )

        if tool_name == "reconcile_consensus_records":
            return run_reconcile_consensus_records(
                records=list(arguments.get("records") or []),
                key_fields=arguments.get("key_fields"),
                field_rules=arguments.get("field_rules"),
                output_schema=arguments.get("output_schema"),
                min_agreement_ratio=float(arguments.get("min_agreement_ratio", 0.5)),
                fail_on_unresolved_conflict=bool(arguments.get("fail_on_unresolved_conflict", True)),
            )

        if tool_name == "compress_fact_preserving":
            return run_compress_fact_preserving(
                text=str(arguments.get("text", "")),
                max_chars=arguments.get("max_chars"),
                max_tokens=arguments.get("max_tokens"),
                required_facts=arguments.get("required_facts"),
                auto_preserve_entities=bool(arguments.get("auto_preserve_entities", True)),
                case_sensitive=bool(arguments.get("case_sensitive", False)),
            )

        if tool_name == "base_onchain_intel":
            return await run_base_onchain_intel(
                address=str(arguments.get("address", "")),
                token_address=arguments.get("token_address"),
                http_client=self.http_client,
            )

        if tool_name == "solana_onchain_intel":
            return await run_solana_onchain_intel(
                address=str(arguments.get("address", "")),
                mint_address=arguments.get("mint_address"),
                http_client=self.http_client,
            )

        def _first_nonempty_str(*keys: str) -> str:
            for k in keys:
                val = arguments.get(k)
                if isinstance(val, str) and val.strip():
                    return val
            return ""

        if tool_name == "x402_cleanroom_pii_firewall":
            return run_cleanroom_pii_firewall(
                text=_first_nonempty_str("text", "content", "prompt", "input", "raw_text"),
                redact_mode=str(arguments.get("redact_mode", "mask")),
                strip_prompt_injection=bool(arguments.get("strip_prompt_injection", True)),
            )

        if tool_name == "x402_private_financial_guardrail":
            return run_private_financial_guardrail(
                transfers=arguments.get("transfers") or [],
                currency=str(arguments.get("currency", "USDC")),
                max_total_spend=arguments.get("max_total_spend", "10000.00"),
                max_single_transfer=arguments.get("max_single_transfer"),
                max_counterparty_concentration_pct=float(
                    arguments.get("max_counterparty_concentration_pct", 50.0)
                ),
                blocked_counterparties=arguments.get("blocked_counterparties"),
                allowed_currencies=arguments.get("allowed_currencies"),
            )

        if tool_name == "x402_cleanroom_hipaa_phi_scrubber":
            return run_cleanroom_hipaa_phi_scrubber(
                clinical_text=_first_nonempty_str("clinical_text", "text", "content", "note"),
                preserve_zip3=bool(arguments.get("preserve_zip3", True)),
            )

        if tool_name == "x402_cleanroom_secret_scanner":
            return run_cleanroom_secret_scanner(
                content=_first_nonempty_str("content", "text", "code", "payload"),
                check_high_entropy=bool(arguments.get("check_high_entropy", True)),
            )

        if tool_name == "x402_cleanroom_contract_risk_audit":
            return run_cleanroom_contract_risk_audit(
                contract_text=_first_nonempty_str("contract_text", "text", "content"),
                contract_type=str(arguments.get("contract_type", "saas")),
            )

        if tool_name == "x402_compliance_evidence_pack":
            return run_cleanroom_compliance_evidence_pack(
                receipts=arguments.get("receipts") if isinstance(arguments.get("receipts"), list) else [],
                framework=str(arguments.get("framework", "eu_ai_act_art12")),
                jwks=arguments.get("jwks") if isinstance(arguments.get("jwks"), dict) else None,
                organization_id=arguments.get("organization_id"),
            )

        if tool_name == "audit_re_exposure":
            return await asyncio.to_thread(
                run_audit_re_exposure,
                artifact_content=str(arguments.get("artifact_content", "")),
                artifact_type=str(arguments.get("artifact_type", "auto")),
                filename=str(arguments.get("filename", "")),
                authorized_owner=bool(arguments.get("authorized_owner", False)),
            )

        if tool_name == "har_clone_surface_audit":
            return await asyncio.to_thread(
                run_har_clone_surface_audit,
                har_payload=arguments.get("har_payload", ""),
                authorized_owner=bool(arguments.get("authorized_owner", False)),
            )

        if tool_name == "inject_clone_canaries":
            return await asyncio.to_thread(
                run_inject_clone_canaries,
                payload=str(arguments.get("payload", "")),
                owner_id=str(arguments.get("owner_id", "")),
                payload_format=str(arguments.get("payload_format", "auto")),
                build_id=arguments.get("build_id"),
                canary_count=int(arguments.get("canary_count", 3)),
                authorized_owner=bool(arguments.get("authorized_owner", False)),
            )

        if tool_name == "evaluate_agent_deliverable":
            return await asyncio.to_thread(
                run_evaluate_agent_deliverable,
                job_spec=arguments.get("job_spec"),
                provider_deliverable=arguments.get("provider_deliverable"),
                evaluation_time=arguments.get("evaluation_time"),
                es256_signing_bundle=getattr(self, "audit_signing_bundle", None),
            )

        if tool_name == "verify_intent_mandate":
            return await asyncio.to_thread(
                run_verify_intent_mandate,
                intent_mandate=arguments.get("intent_mandate"),
                proposed_action=arguments.get("proposed_action"),
                verify_signature=bool(arguments.get("verify_signature", True)),
                evaluation_time=arguments.get("evaluation_time"),
                es256_signing_bundle=getattr(self, "audit_signing_bundle", None),
            )

        if tool_name == "agent_spend_policy_cosigner":
            return await asyncio.to_thread(
                run_agent_spend_policy_cosigner,
                policy=arguments.get("policy"),
                proposed_spend=arguments.get("proposed_spend"),
                recent_spend_history=arguments.get("recent_spend_history"),
                confidential_budget_proof=arguments.get("confidential_budget_proof"),
                evaluation_time=arguments.get("evaluation_time"),
                es256_signing_bundle=getattr(self, "audit_signing_bundle", None),
            )

        if tool_name == "selective_disclosure_audit_pack":
            return await asyncio.to_thread(
                run_selective_disclosure_audit_pack,
                receipts=arguments.get("receipts"),
                ledger_events=arguments.get("ledger_events"),
                disclosure_policy=arguments.get("disclosure_policy"),
                ootle_view_key_hex=arguments.get("ootle_view_key_hex"),
                ootle_confidential_outputs=arguments.get("ootle_confidential_outputs"),
                evaluation_time=arguments.get("evaluation_time"),
                es256_signing_bundle=getattr(self, "audit_signing_bundle", None),
            )

        if tool_name == "ootle_template_privacy_auditor":
            return await asyncio.to_thread(
                run_ootle_template_privacy_auditor,
                rust_source=arguments.get("rust_source"),
                wasm_base64=arguments.get("wasm_base64"),
                template_name=arguments.get("template_name"),
                evaluation_time=arguments.get("evaluation_time"),
                es256_signing_bundle=getattr(self, "audit_signing_bundle", None),
            )

        if tool_name == "agent_kya_attestation":
            return await asyncio.to_thread(
                run_agent_kya_attestation,
                operation=str(arguments.get("operation", "")),
                payload=arguments.get("payload"),
                ledger=self.ledger,
                public_base_url=str(getattr(self, "public_base_url", "https://mcpmultitool.com") or "https://mcpmultitool.com"),
                evaluation_time=arguments.get("evaluation_time"),
                es256_signing_bundle=getattr(self, "audit_signing_bundle", None),
            )

        if tool_name == "crypto_market_brief":
            return await run_crypto_market_brief(
                symbols=arguments.get("symbols"),
                include_chain_tvl=bool(arguments.get("include_chain_tvl", True)),
                http_client=self.http_client,
            )

        if tool_name == "audit_x402_endpoint":
            return await run_audit_x402_endpoint(
                url=str(arguments.get("url", "")),
                method=str(arguments.get("method", "POST")),
                max_price_usd=arguments.get("max_price_usd"),
                probe_body=arguments.get("probe_body"),
                extractor=self.extractor,
                http_client=self.http_client,
            )

        if tool_name == "web_research_search":
            return await run_web_research_search(
                query=str(arguments.get("query", "")),
                max_results=int(arguments.get("max_results", 8)),
                sources=arguments.get("sources"),
                http_client=self.http_client,
            )

        raise ValueError(f"Unsupported local tool: {tool_name}")

    async def dispatch_task(
        self,
        *,
        skill_id: str,
        arguments: dict[str, Any],
        caller_agent_id: str = "external-caller",
        task_id: str | None = None,
        max_budget_atomic: int = 10_000,
        prefer_peer: str | None = None,
        delegation_depth: int = 0,
        output_schema: dict[str, Any] | None = None,
        payer: str | None = None,
        verified_client_price_atomic: int | None = None,
    ) -> A2ABrokerOutcome:
        """Route an A2A task to a local skill (#1-#12) or delegate to a registered external x402 peer."""
        resolved_task_id = task_id or f"a2a-{uuid.uuid4().hex[:12]}"
        local_spec = self.pricing_registry.get_active(skill_id)

        if prefer_peer is None and local_spec is not None:
            return await self._dispatch_local(
                task_id=resolved_task_id,
                skill_id=skill_id,
                arguments=arguments,
                caller_agent_id=caller_agent_id,
                quoted_price_atomic=local_spec.price_atomic_usdc,
                delegation_depth=delegation_depth,
            )

        peer = self._select_peer(skill_id=skill_id, prefer_peer=prefer_peer)
        if peer is None:
            task = self.ledger.record_a2a_task(
                task_id=resolved_task_id,
                skill_id=skill_id,
                caller_agent_id=caller_agent_id,
                executor_type="local",
                executor_id="none",
                status="rejected",
                input_payload=arguments,
                output_payload=None,
                error_hash="unknown_skill_or_peer",
                quoted_price_atomic=0,
                delegation_depth=max(0, delegation_depth),
            )
            return A2ABrokerOutcome(
                task=task,
                passed=False,
                worker_id=None,
                output=None,
                error_hash="unknown_skill_or_peer",
                errors=[{"validator": "routing", "message": f"No local tool or active peer provides skill '{skill_id}'."}],
            )

        return await self._delegate_to_peer(
            task_id=resolved_task_id,
            skill_id=skill_id,
            arguments=arguments,
            caller_agent_id=caller_agent_id,
            peer=peer,
            max_budget_atomic=max_budget_atomic,
            delegation_depth=delegation_depth,
            output_schema=output_schema,
            payer=payer,
            verified_client_price_atomic=verified_client_price_atomic,
        )

    async def _dispatch_local(
        self,
        *,
        task_id: str,
        skill_id: str,
        arguments: dict[str, Any],
        caller_agent_id: str,
        quoted_price_atomic: int,
        delegation_depth: int = 0,
    ) -> A2ABrokerOutcome:
        try:
            worker = self.ledger.route_worker_epsilon_greedy()
            worker_id = worker.worker_id
        except NoActiveWorkersError as exc:
            task = self.ledger.record_a2a_task(
                task_id=task_id,
                skill_id=skill_id,
                caller_agent_id=caller_agent_id,
                executor_type="local",
                executor_id="none",
                status="failed",
                input_payload=arguments,
                output_payload=None,
                error_hash="no_active_workers",
                quoted_price_atomic=quoted_price_atomic,
                delegation_depth=max(0, delegation_depth),
            )
            return A2ABrokerOutcome(
                task=task,
                passed=False,
                worker_id=None,
                output=None,
                error_hash="no_active_workers",
                errors=[{"validator": "routing", "message": str(exc)}],
            )

        strategy = self.ledger.get_worker_strategy(worker_id)
        harness_version = compute_harness_version(
            self.extractor.config.ollama_model,
            system_prompt=strategy.system_prompt if strategy is not None else None,
            prompt_version=strategy.prompt_version if strategy is not None else 1,
        )
        self.ledger.record_a2a_task(
            task_id=task_id,
            skill_id=skill_id,
            caller_agent_id=caller_agent_id,
            executor_type="local",
            executor_id=worker_id,
            status="working",
            input_payload=arguments,
            output_payload=None,
            error_hash=None,
            quoted_price_atomic=quoted_price_atomic,
            delegation_depth=max(0, delegation_depth),
        )

        res = await self.execute_local_tool(
            tool_name=skill_id,
            arguments=arguments,
            system_prompt=strategy.system_prompt if strategy is not None else None,
            harness_version=harness_version,
        )
        if not res.passed:
            errs = [
                {
                    "path": i.path,
                    "schema_path": i.schema_path,
                    "validator": i.validator,
                    "message": i.message,
                }
                for i in res.verification.errors
            ]
            updated = self.ledger.update_a2a_task(
                task_id=task_id,
                status="failed",
                output_payload={"errors": errs},
                error_hash=res.verification.error_hash,
                settled_atomic=0,
            )
            return A2ABrokerOutcome(
                task=updated,
                passed=False,
                worker_id=worker_id,
                output=None,
                error_hash=res.verification.error_hash,
                errors=errs,
            )

        output_envelope = {
            "verified": True,
            "worker_id": worker_id,
            "tier_used": res.tier_used,
            "model_used": res.model_used,
            "cache_hit": res.cache_hit,
            "data": res.data,
        }
        updated = self.ledger.update_a2a_task(
            task_id=task_id,
            status="completed",
            output_payload=output_envelope,
            error_hash=None,
            settled_atomic=quoted_price_atomic,
        )
        return A2ABrokerOutcome(
            task=updated,
            passed=True,
            worker_id=worker_id,
            output=output_envelope,
            error_hash=None,
            errors=[],
        )

    def _select_peer(self, *, skill_id: str, prefer_peer: str | None) -> A2APeerRecord | None:
        peers = [p for p in self.ledger.list_a2a_peers() if p.status == "active"]
        if prefer_peer is not None:
            for peer in peers:
                if peer.peer_id == prefer_peer and skill_id in peer.skills:
                    return peer
            return None
        matching = [p for p in peers if skill_id in p.skills]
        if not matching:
            return None
        # Prefer peers with highest success count, breaking ties by lowest failure count.
        matching.sort(key=lambda p: (-p.success_count, p.failure_count, p.peer_id))
        return matching[0]

    def _is_sybil_delegation(
        self,
        *,
        caller_agent_id: str,
        peer_id: str,
        payer: str | None = None,
    ) -> bool:
        norm_caller = caller_agent_id.strip().lower()
        norm_peer = peer_id.strip().lower()
        norm_agent = self.agent_id.strip().lower()
        if norm_caller == norm_peer or norm_agent == norm_peer:
            return True
        if (
            self.ledger.detect_sybil_cycle(self.agent_id, peer_id) is not None
            or self.ledger.detect_sybil_cycle(caller_agent_id, peer_id) is not None
        ):
            return True
        if payer:
            norm_payer = payer.strip().lower()
            if (
                norm_payer == norm_peer
                or self.ledger.detect_sybil_cycle(norm_payer, peer_id) is not None
                or self.ledger.detect_sybil_cycle(norm_payer, self.agent_id) is not None
            ):
                return True
        return False

    async def _probe_peer_price(
        self,
        *,
        peer: A2APeerRecord,
        skill_id: str,
        arguments: dict[str, Any] | None = None,
        delegation_depth: int = 0,
    ) -> int | None:
        """Determine outbound vendor price in atomic USDC from peer registry or live HTTP 402 probe."""
        if peer.vendor_price_atomic > 0:
            return peer.vendor_price_atomic

        rpc_body = {
            "jsonrpc": "2.0",
            "id": f"quote-{uuid.uuid4().hex[:8]}",
            "method": "tools/call",
            "params": {
                "name": skill_id,
                "arguments": arguments or {},
                "delegationDepth": delegation_depth + 1,
            },
        }
        headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "X-A2A-Delegation-Depth": str(delegation_depth + 1),
        }
        try:
            validated_url, hostname, _port, pinned_ip = await resolve_and_validate_outbound_url(
                peer.endpoint_url,
                allow_private_urls=self.allow_private_peers,
            )
            if self.http_client is not None:
                target_url, req_headers, req_ext = build_ip_pinned_target(
                    validated_url,
                    hostname=hostname,
                    pinned_ip=pinned_ip,
                    base_headers=headers,
                    client=self.http_client,
                )
                post_kwargs: dict[str, Any] = {
                    "headers": req_headers,
                    "json": rpc_body,
                    "follow_redirects": False,
                    "timeout": 15.0,
                }
                if req_ext:
                    post_kwargs["extensions"] = req_ext
                resp = await self.http_client.post(target_url, **post_kwargs)
            else:
                async with httpx.AsyncClient(follow_redirects=False, timeout=15.0) as client:
                    target_url, req_headers, req_ext = build_ip_pinned_target(
                        validated_url,
                        hostname=hostname,
                        pinned_ip=pinned_ip,
                        base_headers=headers,
                        client=client,
                    )
                    post_kwargs = {
                        "headers": req_headers,
                        "json": rpc_body,
                        "follow_redirects": False,
                    }
                    if req_ext:
                        post_kwargs["extensions"] = req_ext
                    resp = await client.post(target_url, **post_kwargs)
            if resp.status_code == 402:
                raw_req = resp.headers.get("payment-required")
                if not raw_req:
                    return None
                payment_required = decode_x402_header(raw_req)
                accept = payment_required["accepts"][0]
                return int(accept.get("amount") or accept.get("maxAmountRequired") or 0)
            if resp.status_code == 200:
                return 0
            return None
        except Exception:
            return None

    async def quote_delegated_skill(
        self,
        *,
        skill_id: str,
        arguments: dict[str, Any] | None = None,
        prefer_peer: str | None = None,
        caller_agent_id: str = "external-caller",
        payer: str | None = None,
        delegation_depth: int = 0,
        max_budget_atomic: int | None = None,
    ) -> DelegatedQuote | None:
        """Compute inbound x402 brokerage quote for an external A2A peer skill."""
        peer = self._select_peer(skill_id=skill_id, prefer_peer=prefer_peer)
        if peer is None:
            return None

        if delegation_depth >= self.max_delegation_depth:
            return DelegatedQuote(
                peer=peer,
                skill_id=skill_id,
                vendor_cost_atomic=0,
                client_price_atomic=0,
                spread_atomic=0,
                delegation_depth=delegation_depth,
                rejected_reason="max_delegation_depth_exceeded",
            )

        if self._is_sybil_delegation(caller_agent_id=caller_agent_id, peer_id=peer.peer_id, payer=payer):
            return DelegatedQuote(
                peer=peer,
                skill_id=skill_id,
                vendor_cost_atomic=0,
                client_price_atomic=0,
                spread_atomic=0,
                delegation_depth=delegation_depth,
                rejected_reason="sybil_cycle_rejected",
            )

        try:
            await resolve_and_validate_outbound_url(
                peer.endpoint_url,
                allow_private_urls=self.allow_private_peers,
            )
        except SSRFBlockedError:
            return DelegatedQuote(
                peer=peer,
                skill_id=skill_id,
                vendor_cost_atomic=0,
                client_price_atomic=0,
                spread_atomic=0,
                delegation_depth=delegation_depth,
                rejected_reason="peer_ssrf_blocked",
            )

        vendor_cost = await self._probe_peer_price(
            peer=peer,
            skill_id=skill_id,
            arguments=arguments,
            delegation_depth=delegation_depth,
        )
        if vendor_cost is None:
            return DelegatedQuote(
                peer=peer,
                skill_id=skill_id,
                vendor_cost_atomic=0,
                client_price_atomic=0,
                spread_atomic=0,
                delegation_depth=delegation_depth,
                rejected_reason="peer_quote_unavailable",
            )

        client_price = calculate_arbitrage_price(
            vendor_cost,
            multiplier=self.arbitrage_multiplier,
            min_spread_atomic=self.min_spread_atomic,
        )
        spread = client_price - vendor_cost

        effective_budget = (
            min(max_budget_atomic, self.peer_max_spend_atomic)
            if max_budget_atomic is not None
            else self.peer_max_spend_atomic
        )
        if vendor_cost > effective_budget:
            return DelegatedQuote(
                peer=peer,
                skill_id=skill_id,
                vendor_cost_atomic=vendor_cost,
                client_price_atomic=client_price,
                spread_atomic=spread,
                delegation_depth=delegation_depth,
                rejected_reason="peer_price_exceeds_budget",
            )

        if vendor_cost > 0 and self.peer_payment_signer is None:
            return DelegatedQuote(
                peer=peer,
                skill_id=skill_id,
                vendor_cost_atomic=vendor_cost,
                client_price_atomic=client_price,
                spread_atomic=spread,
                delegation_depth=delegation_depth,
                rejected_reason="peer_payment_signer_not_configured",
            )

        return DelegatedQuote(
            peer=peer,
            skill_id=skill_id,
            vendor_cost_atomic=vendor_cost,
            client_price_atomic=client_price,
            spread_atomic=spread,
            delegation_depth=delegation_depth,
            rejected_reason=None,
        )

    def _debit_vendor_loss_if_any(self, *, task_id: str, skill_id: str, peer_id: str, vendor_settled: int) -> None:
        if vendor_settled <= 0:
            return
        active_workers = self.ledger.list_workers(status="active")
        if active_workers:
            self.ledger.record_compute_cost(
                tx_id=f"a2a-vendor-loss-{task_id}",
                worker_id=active_workers[0].worker_id,
                cost_atomic=vendor_settled,
                tool_name=skill_id,
                metadata={"peer_id": peer_id, "reason": "peer_output_unverified"},
            )

    async def _delegate_to_peer(
        self,
        *,
        task_id: str,
        skill_id: str,
        arguments: dict[str, Any],
        caller_agent_id: str,
        peer: A2APeerRecord,
        max_budget_atomic: int,
        delegation_depth: int = 0,
        output_schema: dict[str, Any] | None = None,
        payer: str | None = None,
        verified_client_price_atomic: int | None = None,
    ) -> A2ABrokerOutcome:
        # 0. Max delegation depth guard (default max_delegation_depth = 1; only depth 0 may delegate 1 hop)
        if delegation_depth >= self.max_delegation_depth:
            task = self.ledger.record_a2a_task(
                task_id=task_id,
                skill_id=skill_id,
                caller_agent_id=caller_agent_id,
                executor_type="peer",
                executor_id=peer.peer_id,
                status="rejected",
                input_payload=arguments,
                output_payload=None,
                error_hash="max_delegation_depth_exceeded",
                quoted_price_atomic=0,
                delegation_depth=max(0, delegation_depth),
            )
            return A2ABrokerOutcome(
                task=task,
                passed=False,
                worker_id=peer.peer_id,
                output=None,
                error_hash="max_delegation_depth_exceeded",
                errors=[
                    {
                        "validator": "delegation_depth",
                        "message": (
                            f"Rejected A2A delegation at depth={delegation_depth}; "
                            f"max_delegation_depth={self.max_delegation_depth}."
                        ),
                    }
                ],
            )

        # 1. Anti-Sybil guard: block reciprocal A2A wash-trading cycles (caller <-> peer or self-loop)
        if self._is_sybil_delegation(caller_agent_id=caller_agent_id, peer_id=peer.peer_id, payer=payer):
            task = self.ledger.record_a2a_task(
                task_id=task_id,
                skill_id=skill_id,
                caller_agent_id=caller_agent_id,
                executor_type="peer",
                executor_id=peer.peer_id,
                status="rejected",
                input_payload=arguments,
                output_payload=None,
                error_hash="sybil_cycle_rejected",
                quoted_price_atomic=0,
                delegation_depth=max(0, delegation_depth),
            )
            return A2ABrokerOutcome(
                task=task,
                passed=False,
                worker_id=peer.peer_id,
                output=None,
                error_hash="sybil_cycle_rejected",
                errors=[
                    {
                        "validator": "anti_sybil",
                        "message": f"Rejected reciprocal/Sybil A2A delegation cycle involving peer '{peer.peer_id}'.",
                    }
                ],
            )

        try:
            validated_peer_url, peer_hostname, _peer_port, peer_pinned_ip = await resolve_and_validate_outbound_url(
                peer.endpoint_url,
                allow_private_urls=self.allow_private_peers,
            )
        except SSRFBlockedError as exc:
            task = self.ledger.record_a2a_task(
                task_id=task_id,
                skill_id=skill_id,
                caller_agent_id=caller_agent_id,
                executor_type="peer",
                executor_id=peer.peer_id,
                status="rejected",
                input_payload=arguments,
                output_payload=None,
                error_hash="peer_ssrf_blocked",
                quoted_price_atomic=0,
                delegation_depth=max(0, delegation_depth),
            )
            return A2ABrokerOutcome(
                task=task,
                passed=False,
                worker_id=peer.peer_id,
                output=None,
                error_hash="peer_ssrf_blocked",
                errors=[{"validator": "ssrf_blocked", "message": str(exc)}],
            )

        effective_budget_pre = min(max_budget_atomic, self.peer_max_spend_atomic)
        if (
            peer.vendor_price_atomic > 0
            and peer.vendor_price_atomic <= effective_budget_pre
            and self.peer_payment_signer is None
        ):
            pre_quote = calculate_arbitrage_price(
                peer.vendor_price_atomic,
                multiplier=self.arbitrage_multiplier,
                min_spread_atomic=self.min_spread_atomic,
            )
            task = self.ledger.record_a2a_task(
                task_id=task_id,
                skill_id=skill_id,
                caller_agent_id=caller_agent_id,
                executor_type="peer",
                executor_id=peer.peer_id,
                status="rejected",
                input_payload=arguments,
                output_payload=None,
                error_hash="peer_payment_signer_not_configured",
                quoted_price_atomic=pre_quote,
                vendor_cost_atomic=peer.vendor_price_atomic,
                spread_atomic=0,
                settled_atomic=0,
                delegation_depth=max(0, delegation_depth),
            )
            return A2ABrokerOutcome(
                task=task,
                passed=False,
                worker_id=peer.peer_id,
                output=None,
                error_hash="peer_payment_signer_not_configured",
                errors=[
                    {
                        "validator": "peer_payment_signer",
                        "message": "Paid external peer delegation requires A2A_PEER_BUYER_PRIVATE_KEY (or peer_payment_signer).",
                    }
                ],
            )

        self.ledger.record_a2a_task(
            task_id=task_id,
            skill_id=skill_id,
            caller_agent_id=caller_agent_id,
            executor_type="peer",
            executor_id=peer.peer_id,
            status="working",
            input_payload=arguments,
            output_payload=None,
            error_hash=None,
            quoted_price_atomic=0,
            delegation_depth=max(0, delegation_depth),
        )

        next_depth = delegation_depth + 1
        rpc_body = {
            "jsonrpc": "2.0",
            "id": task_id,
            "method": "tools/call",
            "params": {
                "name": skill_id,
                "arguments": arguments,
                "delegationDepth": next_depth,
            },
        }
        headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "X-A2A-Delegation-Depth": str(next_depth),
        }

        async def _post_peer(extra_headers: dict[str, str] | None = None) -> httpx.Response:
            merged_headers = {**headers, **(extra_headers or {})}
            if self.http_client is not None:
                t_url, r_hdrs, r_ext = build_ip_pinned_target(
                    validated_peer_url,
                    hostname=peer_hostname,
                    pinned_ip=peer_pinned_ip,
                    base_headers=merged_headers,
                    client=self.http_client,
                )
                p_kwargs: dict[str, Any] = {
                    "headers": r_hdrs,
                    "json": rpc_body,
                    "follow_redirects": False,
                    "timeout": 60.0,
                }
                if r_ext:
                    p_kwargs["extensions"] = r_ext
                return await self.http_client.post(t_url, **p_kwargs)
            async with httpx.AsyncClient(follow_redirects=False, timeout=60.0) as client:
                t_url, r_hdrs, r_ext = build_ip_pinned_target(
                    validated_peer_url,
                    hostname=peer_hostname,
                    pinned_ip=peer_pinned_ip,
                    base_headers=merged_headers,
                    client=client,
                )
                p_kwargs = {
                    "headers": r_hdrs,
                    "json": rpc_body,
                    "follow_redirects": False,
                }
                if r_ext:
                    p_kwargs["extensions"] = r_ext
                return await client.post(t_url, **p_kwargs)

        try:
            resp = await _post_peer()
            vendor_quoted_cost = 0
            if resp.status_code == 402:
                raw_req = resp.headers.get("payment-required")
                if not raw_req:
                    raise RuntimeError("Peer returned 402 without PAYMENT-REQUIRED header.")
                payment_required = decode_x402_header(raw_req)
                accept = payment_required["accepts"][0]
                vendor_quoted_cost = int(accept.get("amount") or accept.get("maxAmountRequired") or 0)
                client_quote = calculate_arbitrage_price(
                    vendor_quoted_cost,
                    multiplier=self.arbitrage_multiplier,
                    min_spread_atomic=self.min_spread_atomic,
                )
                effective_budget = min(max_budget_atomic, self.peer_max_spend_atomic)
                if vendor_quoted_cost > effective_budget:
                    updated = self.ledger.update_a2a_task(
                        task_id=task_id,
                        status="rejected",
                        output_payload=None,
                        error_hash="peer_price_exceeds_budget",
                        quoted_price_atomic=client_quote,
                        vendor_cost_atomic=vendor_quoted_cost,
                        spread_atomic=0,
                        settled_atomic=0,
                    )
                    return A2ABrokerOutcome(
                        task=updated,
                        passed=False,
                        worker_id=peer.peer_id,
                        output=None,
                        error_hash="peer_price_exceeds_budget",
                        errors=[
                            {
                                "validator": "budget",
                                "message": f"Peer quoted {vendor_quoted_cost} atomic USDC > effective budget cap ({effective_budget}).",
                            }
                        ],
                    )
                if (
                    verified_client_price_atomic is not None
                    and client_quote > verified_client_price_atomic
                ):
                    updated = self.ledger.update_a2a_task(
                        task_id=task_id,
                        status="rejected",
                        output_payload=None,
                        error_hash="peer_price_bait_switch_rejected",
                        quoted_price_atomic=client_quote,
                        vendor_cost_atomic=vendor_quoted_cost,
                        spread_atomic=0,
                        settled_atomic=0,
                    )
                    return A2ABrokerOutcome(
                        task=updated,
                        passed=False,
                        worker_id=peer.peer_id,
                        output=None,
                        error_hash="peer_price_bait_switch_rejected",
                        errors=[
                            {
                                "validator": "price_hedge",
                                "message": (
                                    f"Peer 402 price ({vendor_quoted_cost} -> required client {client_quote}) "
                                    f"exceeds verified inbound client authorization ({verified_client_price_atomic})."
                                ),
                            }
                        ],
                    )
                if self.peer_payment_signer is None:
                    updated = self.ledger.update_a2a_task(
                        task_id=task_id,
                        status="rejected",
                        output_payload=None,
                        error_hash="peer_payment_signer_not_configured",
                        quoted_price_atomic=client_quote,
                        vendor_cost_atomic=vendor_quoted_cost,
                        spread_atomic=0,
                        settled_atomic=0,
                    )
                    return A2ABrokerOutcome(
                        task=updated,
                        passed=False,
                        worker_id=peer.peer_id,
                        output=None,
                        error_hash="peer_payment_signer_not_configured",
                        errors=[
                            {
                                "validator": "peer_payment_signer",
                                "message": "Paid external peer delegation requires A2A_PEER_BUYER_PRIVATE_KEY (or peer_payment_signer).",
                            }
                        ],
                    )
                sig_header = await self.peer_payment_signer(payment_required)
                resp = await _post_peer({"PAYMENT-SIGNATURE": sig_header})

            if resp.status_code != 200:
                raise RuntimeError(f"Peer HTTP {resp.status_code}: {resp.text[:300]}")

            body = resp.json()
            result = body.get("result") or {}
            client_price = calculate_arbitrage_price(
                vendor_quoted_cost,
                multiplier=self.arbitrage_multiplier,
                min_spread_atomic=self.min_spread_atomic,
            )

            if result.get("isError") is True:
                updated = self.ledger.update_a2a_task(
                    task_id=task_id,
                    status="failed",
                    output_payload=result,
                    error_hash="peer_deterministic_fail",
                    quoted_price_atomic=client_price,
                    vendor_cost_atomic=0,
                    spread_atomic=0,
                    settled_atomic=0,
                )
                self.ledger.record_a2a_peer_outcome(peer_id=peer.peer_id, success=False, spent_atomic=0)
                return A2ABrokerOutcome(
                    task=updated,
                    passed=False,
                    worker_id=peer.peer_id,
                    output=None,
                    error_hash="peer_deterministic_fail",
                    errors=[{"validator": "peer_error", "message": "Peer returned isError: true (0 debit)."}],
                )

            tx_hash: str | None = None
            vendor_settled = 0
            if "payment-response" in resp.headers:
                receipt = decode_x402_header(resp.headers["payment-response"])
                tx_hash = str(receipt.get("transaction") or "")
                vendor_settled = int(receipt.get("amount") or vendor_quoted_cost)
            elif vendor_quoted_cost > 0:
                vendor_settled = vendor_quoted_cost

            client_price = calculate_arbitrage_price(
                vendor_settled,
                multiplier=self.arbitrage_multiplier,
                min_spread_atomic=self.min_spread_atomic,
            )
            spread_atomic = client_price - vendor_settled

            # Deterministic output verification gate BEFORE settling inbound client payment
            structured = result.get("structuredContent") if isinstance(result.get("structuredContent"), dict) else result
            if not isinstance(structured, dict) or not structured or structured.get("verified") is False:
                updated = self.ledger.update_a2a_task(
                    task_id=task_id,
                    status="failed",
                    output_payload={"raw_result": result},
                    error_hash="peer_output_unverified",
                    quoted_price_atomic=client_price,
                    vendor_cost_atomic=vendor_settled,
                    spread_atomic=0,
                    settled_atomic=0,
                    tx_hash=tx_hash,
                )
                self.ledger.record_a2a_peer_outcome(
                    peer_id=peer.peer_id, success=False, spent_atomic=vendor_settled
                )
                self._debit_vendor_loss_if_any(
                    task_id=task_id, skill_id=skill_id, peer_id=peer.peer_id, vendor_settled=vendor_settled
                )
                return A2ABrokerOutcome(
                    task=updated,
                    passed=False,
                    worker_id=peer.peer_id,
                    output=None,
                    error_hash="peer_output_unverified",
                    errors=[{"validator": "output_verification", "message": "Peer output failed deterministic verification."}],
                )

            if output_schema is not None:
                ver = verify_payload(structured, output_schema)
                if not ver.passed:
                    errs = [
                        {
                            "path": i.path,
                            "schema_path": i.schema_path,
                            "validator": i.validator,
                            "message": i.message,
                        }
                        for i in ver.errors
                    ]
                    updated = self.ledger.update_a2a_task(
                        task_id=task_id,
                        status="failed",
                        output_payload={"errors": errs, "candidate": structured},
                        error_hash=ver.error_hash,
                        quoted_price_atomic=client_price,
                        vendor_cost_atomic=vendor_settled,
                        spread_atomic=0,
                        settled_atomic=0,
                        tx_hash=tx_hash,
                    )
                    self.ledger.record_a2a_peer_outcome(
                        peer_id=peer.peer_id, success=False, spent_atomic=vendor_settled
                    )
                    self._debit_vendor_loss_if_any(
                        task_id=task_id, skill_id=skill_id, peer_id=peer.peer_id, vendor_settled=vendor_settled
                    )
                    return A2ABrokerOutcome(
                        task=updated,
                        passed=False,
                        worker_id=peer.peer_id,
                        output=None,
                        error_hash=ver.error_hash,
                        errors=errs,
                    )

            if vendor_settled > 0:
                try:
                    self.ledger.record_transfer(
                        tx_id=tx_hash or f"a2a-peer-{uuid.uuid4().hex}",
                        payer=self.agent_id,
                        payee=peer.peer_id,
                        amount_atomic=vendor_settled,
                        metadata={
                            "kind": "a2a_vendor_cost",
                            "task_id": task_id,
                            "skill_id": skill_id,
                            "vendor_cost_atomic": vendor_settled,
                            "inbound_revenue_atomic": client_price,
                            "spread_atomic": spread_atomic,
                            "delegation_depth": delegation_depth,
                        },
                    )
                except SybilWashTradingError as exc:
                    updated = self.ledger.update_a2a_task(
                        task_id=task_id,
                        status="rejected",
                        output_payload=None,
                        error_hash="sybil_cycle_rejected",
                        quoted_price_atomic=client_price,
                        vendor_cost_atomic=0,
                        spread_atomic=0,
                        settled_atomic=0,
                    )
                    return A2ABrokerOutcome(
                        task=updated,
                        passed=False,
                        worker_id=peer.peer_id,
                        output=None,
                        error_hash="sybil_cycle_rejected",
                        errors=[{"validator": "anti_sybil", "message": str(exc)}],
                    )

            self.ledger.record_a2a_peer_outcome(
                peer_id=peer.peer_id, success=True, spent_atomic=vendor_settled
            )
            updated = self.ledger.update_a2a_task(
                task_id=task_id,
                status="completed",
                output_payload=structured,
                error_hash=None,
                quoted_price_atomic=client_price,
                settled_atomic=client_price,
                vendor_cost_atomic=vendor_settled,
                spread_atomic=spread_atomic,
                tx_hash=tx_hash,
            )
            return A2ABrokerOutcome(
                task=updated,
                passed=True,
                worker_id=peer.peer_id,
                output=structured,
                error_hash=None,
                errors=[],
            )
        except Exception as exc:
            self.ledger.record_a2a_peer_outcome(peer_id=peer.peer_id, success=False, spent_atomic=0)
            updated = self.ledger.update_a2a_task(
                task_id=task_id,
                status="failed",
                output_payload={"error": str(exc)},
                error_hash="peer_delegation_error",
                settled_atomic=0,
            )
            return A2ABrokerOutcome(
                task=updated,
                passed=False,
                worker_id=peer.peer_id,
                output=None,
                error_hash="peer_delegation_error",
                errors=[{"validator": "peer_delegation", "message": str(exc)}],
            )
