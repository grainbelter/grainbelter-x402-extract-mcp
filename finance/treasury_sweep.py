"""Stage 2 Automated 60/30/10 Treasury Sweep Engine (Dry-Run & Live EVM ERC-20 Sweep).

Sweeps accrued `owner_sweep` (10%) atomic USDC from the SQLite WAL ledger to an operator-configured
cold wallet using two-phase ACID reservation + automatic rollback on broadcast failure.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

import httpx
from dotenv import load_dotenv
from eth_abi import encode as abi_encode
from eth_account import Account
from eth_utils import keccak

from finance.ledger import SwarmLedger, TreasurySweepRecord

RpcCaller = Callable[[str, list[Any]], Awaitable[Any]]

ERC20_TRANSFER_SELECTOR = keccak(b"transfer(address,uint256)")[:4]
_EVM_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_FORBIDDEN_BURN_ADDRESSES = frozenset(
    {
        "0x0000000000000000000000000000000000000000",
        "0x000000000000000000000000000000000000dead",
    }
)


class SweepValidationError(ValueError):
    """Raised when sweep parameters violate destination or safety invariants."""


class BroadcastReceiptPendingError(TimeoutError):
    """Raised when a raw tx was accepted by the RPC node (`tx_hash` exists) but receipt confirmation timed out."""

    def __init__(self, tx_hash: str, message: str) -> None:
        super().__init__(message)
        self.tx_hash = tx_hash


def _parse_chain_id(network: str) -> int:
    if network.startswith("eip155:"):
        return int(network.split(":", 1)[1])
    if network == "base-sepolia":
        return 84532
    if network == "base":
        return 8453
    raise SweepValidationError(f"Unsupported network identifier for EVM sweep: {network}")


def encode_erc20_transfer(to_address: str, amount_atomic: int) -> str:
    """ABI-encode ERC-20 transfer(address to, uint256 value) calldata."""
    if not _EVM_ADDRESS_RE.match(to_address):
        raise SweepValidationError(f"Invalid EVM address: {to_address}")
    if isinstance(amount_atomic, bool) or not isinstance(amount_atomic, int) or amount_atomic <= 0:
        raise SweepValidationError("amount_atomic must be a positive integer")
    encoded = abi_encode(["address", "uint256"], [to_address, amount_atomic])
    return "0x" + (ERC20_TRANSFER_SELECTOR + encoded).hex()


def validate_sweep_addresses(to_address: str, from_address: str) -> None:
    """Block malformed, burn, or self-loop sweep destinations."""
    if not _EVM_ADDRESS_RE.match(to_address):
        raise SweepValidationError(f"Invalid TREASURY_COLD_WALLET_ADDRESS: '{to_address}'")
    if not _EVM_ADDRESS_RE.match(from_address):
        raise SweepValidationError(f"Invalid hot wallet address: '{from_address}'")
    if to_address.lower() in _FORBIDDEN_BURN_ADDRESSES:
        raise SweepValidationError(f"Refusing to sweep treasury to burn address: {to_address}")
    if to_address.lower() == from_address.lower():
        raise SweepValidationError("Refusing self-loop treasury sweep (from_address == to_address)")


@dataclass(frozen=True)
class TreasurySweepConfig:
    """Environment-driven treasury sweep configuration (never hardcode private keys)."""

    rpc_url: str = field(
        default_factory=lambda: os.getenv("BASE_RPC_URL", "https://sepolia.base.org").strip()
    )
    network: str = field(default_factory=lambda: os.getenv("X402_NETWORK", "eip155:84532").strip())
    usdc_contract: str = field(
        default_factory=lambda: os.getenv(
            "X402_USDC_CONTRACT",
            os.getenv("X402_ASSET", "0x036CbD53842c5426634e7929541eC2318f3dCF7e"),
        ).strip()
    )
    cold_wallet_address: str = field(
        default_factory=lambda: os.getenv("TREASURY_COLD_WALLET_ADDRESS", "").strip()
    )
    hot_wallet_private_key: str = field(
        default_factory=lambda: (
            os.getenv("SWARM_RECEIVER_PRIVATE_KEY", "").strip()
            or os.getenv("TREASURY_HOT_WALLET_PRIVATE_KEY", "").strip()
        )
    )
    hot_wallet_address_override: str = field(
        default_factory=lambda: os.getenv(
            "X402_PAY_TO",
            os.getenv("X402_PAY_TO_ADDRESS", ""),
        ).strip()
    )
    bucket_name: str = field(
        default_factory=lambda: os.getenv("TREASURY_SWEEP_BUCKET", "owner_sweep").strip()
    )
    min_sweep_atomic_usdc: int = field(
        default_factory=lambda: int(
            os.getenv(
                "TREASURY_SWEEP_MIN_ATOMIC_USDC",
                os.getenv("TREASURY_SWEEP_MIN_ATOMIC", "1000"),
            )
        )
    )
    max_single_run_outflow_atomic: int = field(
        default_factory=lambda: int(os.getenv("MAX_SINGLE_RUN_OUTFLOW_ATOMIC", "5000000"))
    )
    receipt_poll_attempts: int = 20
    receipt_poll_interval_seconds: float = 2.0


@dataclass(frozen=True)
class SweepOutcome:
    """Result of running a dry-run or live treasury sweep."""

    action: str  # "dry_run", "confirmed", "skipped", "pending_confirmation", "failed_rolled_back"
    bucket_name: str
    amount_atomic: int
    from_address: str | None
    to_address: str | None
    network: str
    calldata: str | None
    tx_hash: str | None
    sweep_record: TreasurySweepRecord | None
    reason: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "bucket_name": self.bucket_name,
            "amount_atomic": self.amount_atomic,
            "from_address": self.from_address,
            "to_address": self.to_address,
            "network": self.network,
            "calldata": self.calldata,
            "tx_hash": self.tx_hash,
            "sweep_id": self.sweep_record.sweep_id if self.sweep_record else None,
            "status": self.sweep_record.status if self.sweep_record else None,
            "reason": self.reason,
        }


class TreasurySweeper:
    """Two-phase ACID treasury sweeper for the 60/30/10 symbiotic ledger."""

    def __init__(
        self,
        *,
        ledger: SwarmLedger,
        config: TreasurySweepConfig | None = None,
        rpc_caller: RpcCaller | None = None,
    ) -> None:
        self.ledger = ledger
        self.config = config or TreasurySweepConfig()
        self._rpc_caller = rpc_caller

    async def _rpc(self, method: str, params: list[Any]) -> Any:
        if self._rpc_caller is not None:
            return await self._rpc_caller(method, params)

        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.post(
                self.config.rpc_url,
                json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
            )
            resp.raise_for_status()
            body = resp.json()
        if "error" in body:
            raise RuntimeError(f"JSON-RPC {method} error: {body['error']}")
        return body["result"]

    def _resolve_hot_wallet_address(self, *, live: bool) -> str:
        if self.config.hot_wallet_private_key:
            derived = Account.from_key(self.config.hot_wallet_private_key).address
            if (
                live
                and self.config.hot_wallet_address_override
                and _EVM_ADDRESS_RE.match(self.config.hot_wallet_address_override)
                and derived.lower() != self.config.hot_wallet_address_override.lower()
            ):
                raise SweepValidationError(
                    f"SWARM_RECEIVER_PRIVATE_KEY derives to {derived}, mismatching configured X402_PAY_TO ({self.config.hot_wallet_address_override})."
                )
            return derived
        if live:
            raise SweepValidationError(
                "SWARM_RECEIVER_PRIVATE_KEY (or TREASURY_HOT_WALLET_PRIVATE_KEY) is required for --live sweeps."
            )
        if self.config.hot_wallet_address_override:
            return self.config.hot_wallet_address_override
        raise SweepValidationError(
            "Set X402_PAY_TO or SWARM_RECEIVER_PRIVATE_KEY to resolve source address."
        )

    async def reconcile_pending_sweeps(self) -> list[dict[str, Any]]:
        """Reconcile any previously broadcast `pending` sweeps before initiating new transfers."""
        reconciled: list[dict[str, Any]] = []
        for rec in self.ledger.list_treasury_sweeps(status="pending"):
            if not rec.tx_hash:
                continue
            try:
                receipt = await self._rpc("eth_getTransactionReceipt", [rec.tx_hash])
            except Exception:
                continue
            if receipt is None:
                continue
            status_int = int(str(receipt.get("status", "0x0")), 16)
            if status_int == 1:
                self.ledger.finalize_treasury_sweep(sweep_id=rec.sweep_id, tx_hash=rec.tx_hash)
                reconciled.append({"sweep_id": rec.sweep_id, "tx_hash": rec.tx_hash, "action": "confirmed"})
            else:
                self.ledger.rollback_treasury_sweep(
                    sweep_id=rec.sweep_id,
                    error_message=f"Reconciled on-chain revert (status=0x0) for tx {rec.tx_hash}",
                )
                reconciled.append({"sweep_id": rec.sweep_id, "tx_hash": rec.tx_hash, "action": "rolled_back"})
        return reconciled

    async def reconcile_pending_referral_payouts(self) -> list[dict[str, Any]]:
        """Reconcile any previously broadcast `pending` referral payouts before initiating new payouts."""
        reconciled: list[dict[str, Any]] = []
        for rec in self.ledger.list_referral_payouts(status="pending"):
            if not rec.tx_hash:
                continue
            try:
                receipt = await self._rpc("eth_getTransactionReceipt", [rec.tx_hash])
            except Exception:
                continue
            if receipt is None:
                continue
            status_int = int(str(receipt.get("status", "0x0")), 16)
            if status_int == 1:
                self.ledger.finalize_referral_payout(payout_id=rec.payout_id, tx_hash=rec.tx_hash)
                reconciled.append({"payout_id": rec.payout_id, "tx_hash": rec.tx_hash, "action": "confirmed"})
            else:
                self.ledger.rollback_referral_payout(
                    payout_id=rec.payout_id,
                    error_message=f"Reconciled on-chain revert (status=0x0) for tx {rec.tx_hash}",
                )
                reconciled.append({"payout_id": rec.payout_id, "tx_hash": rec.tx_hash, "action": "rolled_back"})
        return reconciled

    async def _broadcast_and_confirm_erc20_transfer(
        self,
        *,
        from_address: str,
        to_address: str,
        calldata: str,
        on_broadcast: Callable[[str], Any] | None = None,
    ) -> str:
        chain_id = _parse_chain_id(self.config.network)
        nonce_hex = await self._rpc("eth_getTransactionCount", [from_address, "pending"])
        nonce = int(nonce_hex, 16)

        try:
            priority_hex = await self._rpc("eth_maxPriorityFeePerGas", [])
            max_priority_fee = int(priority_hex, 16)
        except Exception:
            max_priority_fee = 1_000_000  # 0.001 gwei fallback on Base L2

        latest_block = await self._rpc("eth_getBlockByNumber", ["latest", False])
        base_fee = int(latest_block.get("baseFeePerGas", "0x3b9aca00"), 16)
        max_fee_per_gas = (base_fee * 2) + max_priority_fee

        gas_hex = await self._rpc(
            "eth_estimateGas",
            [{"from": from_address, "to": self.config.usdc_contract, "data": calldata}],
        )
        gas_limit = int(int(gas_hex, 16) * 1.2)

        tx = {
            "type": 2,
            "chainId": chain_id,
            "nonce": nonce,
            "to": self.config.usdc_contract,
            "value": 0,
            "data": calldata,
            "gas": gas_limit,
            "maxPriorityFeePerGas": max_priority_fee,
            "maxFeePerGas": max_fee_per_gas,
        }
        signed = Account.sign_transaction(tx, self.config.hot_wallet_private_key)
        raw_tx = signed.raw_transaction.hex()
        if not raw_tx.startswith("0x"):
            raw_tx = "0x" + raw_tx

        tx_hash = str(await self._rpc("eth_sendRawTransaction", [raw_tx]))
        if on_broadcast is not None:
            on_broadcast(tx_hash)

        for _ in range(self.config.receipt_poll_attempts):
            try:
                receipt = await self._rpc("eth_getTransactionReceipt", [tx_hash])
            except Exception as exc:
                raise BroadcastReceiptPendingError(
                    tx_hash,
                    f"RPC error while polling receipt for already-broadcast tx {tx_hash}: {exc}",
                ) from exc
            if receipt is not None:
                status_int = int(str(receipt.get("status", "0x0")), 16)
                if status_int != 1:
                    raise RuntimeError(f"ERC-20 sweep tx reverted on-chain: {tx_hash}")
                return tx_hash
            await asyncio.sleep(self.config.receipt_poll_interval_seconds)

        raise BroadcastReceiptPendingError(
            tx_hash, f"Timed out waiting for Base receipt for tx {tx_hash}"
        )

    async def execute_sweep(
        self,
        *,
        dry_run: bool = True,
        bucket_name: str | None = None,
        amount_atomic: int | None = None,
    ) -> SweepOutcome:
        """Execute a dry-run preview or live two-phase ACID ERC-20 treasury sweep."""
        if not dry_run:
            await self.reconcile_pending_sweeps()

        bucket = bucket_name or self.config.bucket_name
        balances = self.ledger.get_treasury_balances()
        available = balances.get(bucket, 0)
        if bucket == "owner_sweep":
            cap_addr = ""
            try:
                cap_addr = self._resolve_hot_wallet_address(live=not dry_run)
            except SweepValidationError:
                cap_addr = (
                    self.config.hot_wallet_address_override
                    or os.getenv("X402_PAY_TO")
                    or os.getenv("X402_PAY_TO_ADDRESS")
                    or ""
                ).strip()
            if cap_addr:
                organic_cap = self.ledger.get_organic_owner_sweep_available_atomic(
                    cap_addr,
                    network=self.config.network,
                )
                available = min(available, organic_cap)
        sweep_amount = available if amount_atomic is None else amount_atomic
        if bucket == "owner_sweep" and amount_atomic is not None and amount_atomic > available:
            raise SweepValidationError(
                f"Requested owner_sweep ({amount_atomic} atomic USDC) exceeds organic third-party "
                f"available balance ({available} atomic USDC)."
            )

        if self.config.max_single_run_outflow_atomic > 0 and sweep_amount > self.config.max_single_run_outflow_atomic:
            if amount_atomic is not None:
                raise SweepValidationError(
                    f"Requested sweep ({sweep_amount} atomic USDC) exceeds "
                    f"MAX_SINGLE_RUN_OUTFLOW_ATOMIC ({self.config.max_single_run_outflow_atomic} atomic USDC)."
                )
            sweep_amount = self.config.max_single_run_outflow_atomic

        if sweep_amount <= 0 or sweep_amount < self.config.min_sweep_atomic_usdc:
            return SweepOutcome(
                action="skipped",
                bucket_name=bucket,
                amount_atomic=sweep_amount,
                from_address=None,
                to_address=self.config.cold_wallet_address or None,
                network=self.config.network,
                calldata=None,
                tx_hash=None,
                sweep_record=None,
                reason=(
                    f"Bucket '{bucket}' organic sweepable balance ({sweep_amount} atomic USDC) is below "
                    f"min threshold ({self.config.min_sweep_atomic_usdc} atomic USDC)."
                ),
            )

        from_address = self._resolve_hot_wallet_address(live=not dry_run)
        to_address = self.config.cold_wallet_address
        validate_sweep_addresses(to_address, from_address)
        calldata = encode_erc20_transfer(to_address, sweep_amount)
        sweep_id = f"sweep-{uuid.uuid4().hex}"

        if dry_run:
            record = self.ledger.reserve_treasury_sweep(
                sweep_id=sweep_id,
                bucket_name=bucket,
                amount_atomic=sweep_amount,
                from_address=from_address,
                to_address=to_address,
                network=self.config.network,
                dry_run=True,
            )
            return SweepOutcome(
                action="dry_run",
                bucket_name=bucket,
                amount_atomic=sweep_amount,
                from_address=from_address,
                to_address=to_address,
                network=self.config.network,
                calldata=calldata,
                tx_hash=None,
                sweep_record=record,
                reason="Dry-run validated destination, threshold, and ERC-20 transfer calldata; bucket untouched.",
            )

        # Phase 1: Atomically reserve bucket funds in SQLite WAL before broadcasting.
        self.ledger.reserve_treasury_sweep(
            sweep_id=sweep_id,
            bucket_name=bucket,
            amount_atomic=sweep_amount,
            from_address=from_address,
            to_address=to_address,
            network=self.config.network,
            dry_run=False,
        )

        # Phase 2: Broadcast & confirm.
        # Only pre-broadcast failures or confirmed on-chain reverts (status=0x0) roll back the bucket;
        # post-broadcast receipt timeouts remain `pending` with tx_hash persisted so retries never double-pay!
        try:
            tx_hash = await self._broadcast_and_confirm_erc20_transfer(
                from_address=from_address,
                to_address=to_address,
                calldata=calldata,
                on_broadcast=lambda h: self.ledger.record_treasury_sweep_broadcast(
                    sweep_id=sweep_id, tx_hash=h
                ),
            )
            confirmed = self.ledger.finalize_treasury_sweep(sweep_id=sweep_id, tx_hash=tx_hash)
            return SweepOutcome(
                action="confirmed",
                bucket_name=bucket,
                amount_atomic=sweep_amount,
                from_address=from_address,
                to_address=to_address,
                network=self.config.network,
                calldata=calldata,
                tx_hash=tx_hash,
                sweep_record=confirmed,
                reason=f"Swept {sweep_amount} atomic USDC from '{bucket}' to {to_address} (tx={tx_hash}).",
            )
        except BroadcastReceiptPendingError as exc:
            pending_rows = [
                r for r in self.ledger.list_treasury_sweeps(status="pending") if r.sweep_id == sweep_id
            ]
            pending_rec = pending_rows[0] if pending_rows else None
            return SweepOutcome(
                action="pending_confirmation",
                bucket_name=bucket,
                amount_atomic=sweep_amount,
                from_address=from_address,
                to_address=to_address,
                network=self.config.network,
                calldata=calldata,
                tx_hash=exc.tx_hash,
                sweep_record=pending_rec,
                reason=(
                    f"Broadcast accepted (tx={exc.tx_hash}) and bucket reservation preserved pending receipt confirmation: {exc}"
                ),
            )
        except Exception as exc:
            failed = self.ledger.rollback_treasury_sweep(
                sweep_id=sweep_id, error_message=str(exc)
            )
            return SweepOutcome(
                action="failed_rolled_back",
                bucket_name=bucket,
                amount_atomic=sweep_amount,
                from_address=from_address,
                to_address=to_address,
                network=self.config.network,
                calldata=calldata,
                tx_hash=None,
                sweep_record=failed,
                reason=f"Broadcast failed and bucket funds were restored atomically: {exc}",
            )

    async def execute_referral_payouts(
        self,
        *,
        dry_run: bool = True,
        payout_threshold_atomic: int | None = None,
        max_outflow_override_atomic: int | None = None,
    ) -> list[dict[str, Any]]:
        """Batch-disburse accrued referral rebates >= threshold (excluding Sybil-flagged wallets) within single-run outflow cap."""
        from scripts.swarm_status import collect_swarm_status

        if not dry_run:
            await self.reconcile_pending_referral_payouts()

        threshold = (
            int(payout_threshold_atomic)
            if payout_threshold_atomic is not None
            else int(os.getenv("REFERRAL_PAYOUT_THRESHOLD_ATOMIC", "250000"))
        )
        snap = collect_swarm_status(self.ledger.db_path, referral_payout_threshold_atomic=threshold)
        sybil_set = {str(item["account"]).lower() for item in snap.get("sybil_flagged_accounts", [])}

        if max_outflow_override_atomic is not None:
            remaining_cap = max(0, int(max_outflow_override_atomic))
        elif self.config.max_single_run_outflow_atomic > 0:
            remaining_cap = self.config.max_single_run_outflow_atomic
        else:
            remaining_cap = 10**18

        results: list[dict[str, Any]] = []
        eligible = [
            r for r in self.ledger.list_referrals()
            if int(r["accrued_atomic"]) >= threshold
        ]
        if not eligible:
            return results

        from_address = self._resolve_hot_wallet_address(live=not dry_run)

        for ref in eligible:
            wallet = str(ref["referrer_wallet"]).strip()
            accrued = int(ref["accrued_atomic"])
            if wallet.lower() in sybil_set:
                results.append(
                    {
                        "referrer_wallet": wallet,
                        "action": "held_sybil_flagged",
                        "amount_atomic": 0,
                        "tx_hash": None,
                    }
                )
                continue
            if remaining_cap <= 0:
                results.append(
                    {
                        "referrer_wallet": wallet,
                        "action": "deferred_outflow_cap",
                        "amount_atomic": 0,
                        "tx_hash": None,
                    }
                )
                continue

            pay_amount = min(accrued, remaining_cap)
            if pay_amount < threshold:
                results.append(
                    {
                        "referrer_wallet": wallet,
                        "action": "deferred_outflow_cap",
                        "amount_atomic": 0,
                        "tx_hash": None,
                    }
                )
                continue

            try:
                validate_sweep_addresses(wallet, from_address)
                calldata = encode_erc20_transfer(wallet, pay_amount)
            except Exception as exc:
                results.append(
                    {
                        "referrer_wallet": wallet,
                        "action": "invalid_destination_skipped",
                        "amount_atomic": 0,
                        "tx_hash": None,
                        "error": str(exc),
                    }
                )
                continue

            payout_id = f"refpay-{uuid.uuid4().hex}"
            if dry_run:
                self.ledger.reserve_referral_payout(
                    payout_id=payout_id,
                    referrer_wallet=wallet,
                    amount_atomic=pay_amount,
                    from_address=from_address,
                    to_address=wallet,
                    network=self.config.network,
                    dry_run=True,
                )
                remaining_cap -= pay_amount
                results.append(
                    {
                        "referrer_wallet": wallet,
                        "action": "dry_run",
                        "amount_atomic": pay_amount,
                        "calldata": calldata,
                        "tx_hash": None,
                        "payout_id": payout_id,
                    }
                )
                continue

            # Two-phase ACID reservation before ERC-20 broadcast
            self.ledger.reserve_referral_payout(
                payout_id=payout_id,
                referrer_wallet=wallet,
                amount_atomic=pay_amount,
                from_address=from_address,
                to_address=wallet,
                network=self.config.network,
                dry_run=False,
            )
            try:
                tx_hash = await self._broadcast_and_confirm_erc20_transfer(
                    from_address=from_address,
                    to_address=wallet,
                    calldata=calldata,
                    on_broadcast=lambda h, pid=payout_id: self.ledger.record_referral_payout_broadcast(
                        payout_id=pid, tx_hash=h
                    ),
                )
                self.ledger.finalize_referral_payout(
                    payout_id=payout_id,
                    tx_hash=tx_hash,
                )
                remaining_cap -= pay_amount
                results.append(
                    {
                        "referrer_wallet": wallet,
                        "action": "confirmed",
                        "amount_atomic": pay_amount,
                        "calldata": calldata,
                        "tx_hash": tx_hash,
                        "payout_id": payout_id,
                    }
                )
            except BroadcastReceiptPendingError as exc:
                remaining_cap -= pay_amount
                results.append(
                    {
                        "referrer_wallet": wallet,
                        "action": "pending_confirmation",
                        "amount_atomic": pay_amount,
                        "calldata": calldata,
                        "tx_hash": exc.tx_hash,
                        "payout_id": payout_id,
                    }
                )
            except Exception as exc:
                self.ledger.rollback_referral_payout(
                    payout_id=payout_id,
                    error_message=str(exc),
                )
                results.append(
                    {
                        "referrer_wallet": wallet,
                        "action": "failed_rolled_back",
                        "amount_atomic": 0,
                        "tx_hash": None,
                        "payout_id": payout_id,
                        "error": str(exc),
                    }
                )
        return results

    async def execute_combined_sweep_run(
        self,
        *,
        dry_run: bool = True,
        bucket_name: str | None = None,
        sweep_referrals: bool = True,
        payout_threshold_atomic: int | None = None,
    ) -> dict[str, Any]:
        """Run owner treasury sweep + optional referral payouts under ONE shared MAX_SINGLE_RUN_OUTFLOW_ATOMIC cap."""
        outcome = await self.execute_sweep(dry_run=dry_run, bucket_name=bucket_name)
        output: dict[str, Any] = outcome.as_dict()
        if sweep_referrals:
            consumed = (
                outcome.amount_atomic
                if outcome.action in ("dry_run", "confirmed", "pending_confirmation")
                else 0
            )
            remaining_override = (
                max(0, self.config.max_single_run_outflow_atomic - consumed)
                if self.config.max_single_run_outflow_atomic > 0
                else None
            )
            output["referral_payouts"] = await self.execute_referral_payouts(
                dry_run=dry_run,
                payout_threshold_atomic=payout_threshold_atomic,
                max_outflow_override_atomic=remaining_override,
            )
        return output


def _cli() -> int:
    import sys

    if "pytest" not in sys.modules and "PYTEST_CURRENT_TEST" not in os.environ:
        load_dotenv()
    treasury_env_file = os.getenv("TREASURY_ENV_FILE", "/etc/x402-treasury.env").strip()
    if treasury_env_file and os.path.isfile(treasury_env_file) and os.access(treasury_env_file, os.R_OK):
        load_dotenv(treasury_env_file, override=True)
    parser = argparse.ArgumentParser(description="Stage 2 Automated 60/30/10 Treasury & Referral Sweep")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", default=True, help="Preview sweep without broadcasting (default)")
    mode.add_argument("--live", action="store_true", help="Broadcast real ERC-20 transfer on configured EVM network")
    parser.add_argument("--bucket", type=str, default=None, help="Override treasury bucket (default: owner_sweep)")
    parser.add_argument("--sweep-referrals", action="store_true", help="Also disburse eligible >= threshold referral rebates")
    parser.add_argument(
        "--reconcile-self-seeds",
        action="store_true",
        help="Idempotently reverse any historical phantom bucket/worker credits from self-seed (payer == pay_to) rows",
    )
    args = parser.parse_args()

    ledger = SwarmLedger()
    cfg = TreasurySweepConfig()
    if args.reconcile_self_seeds:
        pay_to_addr = (
            cfg.hot_wallet_address_override
            or os.getenv("X402_PAY_TO")
            or os.getenv("X402_PAY_TO_ADDRESS")
            or ""
        ).strip()
        if not pay_to_addr and cfg.hot_wallet_private_key:
            pay_to_addr = Account.from_key(cfg.hot_wallet_private_key).address
        if not pay_to_addr:
            print(json.dumps({"error": "Cannot resolve pay_to address for self-seed reconciliation."}))
            return 1
        rec_summary = ledger.reconcile_self_seed_buckets(pay_to_addr)
        print(json.dumps(rec_summary, indent=2))
        return 0

    sweeper = TreasurySweeper(ledger=ledger, config=cfg)
    output = asyncio.run(
        sweeper.execute_combined_sweep_run(
            dry_run=not args.live,
            bucket_name=args.bucket,
            sweep_referrals=bool(args.sweep_referrals),
        )
    )
    print(json.dumps(output, indent=2))
    return 0 if output.get("action") in ("dry_run", "confirmed", "skipped", "pending_confirmation") else 1


if __name__ == "__main__":
    raise SystemExit(_cli())
