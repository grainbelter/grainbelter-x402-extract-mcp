"""Phase C Offline Benchmark: Tari Ootle Stealth UTXO + XChaCha20-Poly1305 + SQLite WAL Nullifier.

Usage:
    .venv/bin/python -m scripts.benchmark_tari_stealth --iterations 250
"""

from __future__ import annotations

import argparse
import json
import secrets
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from finance.ledger import SwarmLedger
from server.encrypted_payload import (
    load_or_create_x25519_key,
    open_encrypted_envelope,
    seal_encrypted_envelope,
)
from server.tari_stealth import run_offline_stealth_benchmark


def run_full_phase_c_benchmark(*, iterations: int = 250) -> dict:
    stealth_res = run_offline_stealth_benchmark(iterations=iterations)

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        priv, pub = load_or_create_x25519_key(tmp / "x25519.pem")
        pub_bytes = pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        enc_latencies: list[float] = []
        sample_payload = {"text": "Contact ceo@acme.com SSN 123-45-6789 " * 10}
        for _ in range(iterations):
            t0 = time.perf_counter()
            env = seal_encrypted_envelope(sample_payload, recipient_pub_bytes=pub_bytes)
            pt, _ = open_encrypted_envelope(env, recipient_priv=priv)
            assert b"ceo@acme.com" in pt
            enc_latencies.append((time.perf_counter() - t0) * 1000.0)
        enc_latencies.sort()

        ledger = SwarmLedger(tmp / "bench_ledger.db")
        wal_latencies: list[float] = []
        for _ in range(iterations):
            nf = secrets.token_hex(32)
            t0 = time.perf_counter()
            assert not ledger.is_blind_nullifier_spent(nf)
            assert ledger.burn_blind_nullifier(
                nullifier_hash=nf,
                kid="bench-kid",
                tool_name="x402_cleanroom_pii_firewall",
            )
            wal_latencies.append((time.perf_counter() - t0) * 1000.0)
        wal_latencies.sort()

    n = len(enc_latencies)
    return {
        "tari_stealth_utxo_verify": stealth_res,
        "xchacha20_poly1305_seal_open": {
            "iterations": n,
            "p50_ms": round(enc_latencies[n // 2], 4),
            "p95_ms": round(enc_latencies[min(n - 1, int(n * 0.95))], 4),
            "p99_ms": round(enc_latencies[min(n - 1, int(n * 0.99))], 4),
        },
        "sqlite_wal_nullifier_check_burn": {
            "iterations": n,
            "p50_ms": round(wal_latencies[n // 2], 4),
            "p95_ms": round(wal_latencies[min(n - 1, int(n * 0.95))], 4),
            "p99_ms": round(wal_latencies[min(n - 1, int(n * 0.99))], 4),
            "meets_2ms_p50_target": wal_latencies[n // 2] < 2.0,
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark Phase C Tari Stealth, XChaCha20-Poly1305 & WAL nullifiers")
    parser.add_argument("--iterations", type=int, default=250)
    args = parser.parse_args()
    print(json.dumps(run_full_phase_c_benchmark(iterations=args.iterations), indent=2))


if __name__ == "__main__":
    main()
