"""Phase 4 Lightweight Prometheus Metrics Collector & Sliding-Window Rate Limiter."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from typing import Any

from finance.ledger import SwarmLedger


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


class SwarmMetrics:
    """Thread-safe in-process metrics collector rendering Prometheus 0.0.4 exposition text."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._requests: dict[tuple[str, str, str], int] = defaultdict(int)
        self._settled_atomic: dict[tuple[str, str], int] = defaultdict(int)
        self._latency_ms_sum: dict[str, float] = defaultdict(float)
        self._latency_ms_count: dict[str, int] = defaultdict(int)
        self._failovers: dict[str, int] = defaultdict(int)
        self._cache_events: dict[tuple[str, str], int] = defaultdict(int)
        self._started_at = int(time.time())

    def record_request(self, *, endpoint: str, tool: str, outcome: str) -> None:
        with self._lock:
            self._requests[(endpoint, tool, outcome)] += 1

    def record_settlement(self, *, tool: str, network: str, amount_atomic: int) -> None:
        with self._lock:
            self._settled_atomic[(tool, network)] += int(amount_atomic)

    def record_latency_ms(self, *, tool: str, elapsed_ms: float) -> None:
        with self._lock:
            self._latency_ms_sum[tool] += float(elapsed_ms)
            self._latency_ms_count[tool] += 1

    def record_facilitator_failover(self, *, endpoint: str) -> None:
        with self._lock:
            self._failovers[endpoint] += 1

    def record_cache_event(self, *, tool: str, outcome: str) -> None:
        with self._lock:
            self._cache_events[(tool, outcome)] += 1

    def render_prometheus(self, ledger: SwarmLedger) -> str:
        """Render Prometheus text exposition format combining in-memory counters and WAL ledger gauges."""
        lines: list[str] = []
        summary = ledger.get_summary()

        with self._lock:
            requests_snap = dict(self._requests)
            settled_snap = dict(self._settled_atomic)
            lat_sum_snap = dict(self._latency_ms_sum)
            lat_cnt_snap = dict(self._latency_ms_count)
            failover_snap = dict(self._failovers)
            cache_snap = dict(self._cache_events)

        lines.append("# HELP x402_uptime_seconds Seconds since server startup.")
        lines.append("# TYPE x402_uptime_seconds gauge")
        lines.append(f"x402_uptime_seconds {max(0, int(time.time()) - self._started_at)}")

        lines.append("# HELP x402_requests_total Paid MCP and A2A requests by endpoint, tool, and outcome.")
        lines.append("# TYPE x402_requests_total counter")
        for (endpoint, tool, outcome), count in sorted(requests_snap.items()):
            lines.append(
                f'x402_requests_total{{endpoint="{_escape_label(endpoint)}",'
                f'tool="{_escape_label(tool)}",outcome="{_escape_label(outcome)}"}} {count}'
            )

        lines.append("# HELP x402_settlement_atomic_usdc_total Settled atomic USDC (1 USDC = 1,000,000) by tool and network.")
        lines.append("# TYPE x402_settlement_atomic_usdc_total counter")
        for (tool, network), total in sorted(settled_snap.items()):
            lines.append(
                f'x402_settlement_atomic_usdc_total{{tool="{_escape_label(tool)}",'
                f'network="{_escape_label(network)}"}} {total}'
            )

        lines.append("# HELP x402_facilitator_failovers_total Facilitator failover transitions by endpoint.")
        lines.append("# TYPE x402_facilitator_failovers_total counter")
        for endpoint, count in sorted(failover_snap.items()):
            lines.append(f'x402_facilitator_failovers_total{{endpoint="{_escape_label(endpoint)}"}} {count}')

        lines.append("# HELP x402_cache_events_total Verified result cache events by tool and outcome.")
        lines.append("# TYPE x402_cache_events_total counter")
        for (tool, outcome), count in sorted(cache_snap.items()):
            lines.append(
                f'x402_cache_events_total{{tool="{_escape_label(tool)}",'
                f'outcome="{_escape_label(outcome)}"}} {count}'
            )

        lines.append("# HELP x402_tool_latency_ms_sum Cumulative tool execution latency in milliseconds.")
        lines.append("# TYPE x402_tool_latency_ms_sum counter")
        for tool, val in sorted(lat_sum_snap.items()):
            lines.append(f'x402_tool_latency_ms_sum{{tool="{_escape_label(tool)}"}} {val:.3f}')

        lines.append("# HELP x402_tool_latency_ms_count Count of timed tool executions.")
        lines.append("# TYPE x402_tool_latency_ms_count counter")
        for tool, cnt in sorted(lat_cnt_snap.items()):
            lines.append(f'x402_tool_latency_ms_count{{tool="{_escape_label(tool)}"}} {cnt}')

        lines.append("# HELP swarm_workers_by_status Current worker count by lifecycle status.")
        lines.append("# TYPE swarm_workers_by_status gauge")
        lines.append(f'swarm_workers_by_status{{status="active"}} {summary["active_workers"]}')
        lines.append(f'swarm_workers_by_status{{status="frozen"}} {summary["frozen_workers"]}')
        lines.append(f'swarm_workers_by_status{{status="bankrupt"}} {summary["bankrupt_workers"]}')

        lines.append("# HELP swarm_treasury_atomic_usdc Current 60/30/10 treasury bucket balances in atomic USDC.")
        lines.append("# TYPE swarm_treasury_atomic_usdc gauge")
        for bucket, bal in sorted(summary["treasury_atomic_usdc"].items()):
            lines.append(f'swarm_treasury_atomic_usdc{{bucket="{_escape_label(bucket)}"}} {bal}')

        lines.append("# HELP swarm_ledger_settled_transactions_total Total settled transactions recorded in SQLite WAL.")
        lines.append("# TYPE swarm_ledger_settled_transactions_total gauge")
        lines.append(f'swarm_ledger_settled_transactions_total {summary["settled_transactions"]}')

        lines.append("# HELP swarm_ledger_failed_transactions_total Total deterministic zero-debit failures in SQLite WAL.")
        lines.append("# TYPE swarm_ledger_failed_transactions_total gauge")
        lines.append(f'swarm_ledger_failed_transactions_total {summary["failed_transactions"]}')

        lines.append("# HELP swarm_a2a_peers_total Registered A2A peer agents.")
        lines.append("# TYPE swarm_a2a_peers_total gauge")
        lines.append(f'swarm_a2a_peers_total {summary["a2a_peers"]}')

        lines.append("# HELP swarm_a2a_tasks_completed_total Completed A2A broker tasks.")
        lines.append("# TYPE swarm_a2a_tasks_completed_total gauge")
        lines.append(f'swarm_a2a_tasks_completed_total {summary["a2a_tasks_completed"]}')

        lines.append("# HELP swarm_confirmed_sweeps_total Confirmed 60/30/10 treasury sweeps.")
        lines.append("# TYPE swarm_confirmed_sweeps_total gauge")
        lines.append(f'swarm_confirmed_sweeps_total {summary["confirmed_sweeps"]}')

        return "\n".join(lines) + "\n"


class SlidingWindowRateLimiter:
    """In-memory per-client-IP sliding-window rate limiter protecting paid endpoints from DoS."""

    def __init__(
        self,
        max_requests_per_minute: int = 120,
        window_seconds: float = 60.0,
        max_keys: int = 10_000,
    ) -> None:
        self.max_requests = int(max_requests_per_minute)
        self.window_seconds = float(window_seconds)
        self.max_keys = max(64, int(max_keys))
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def _prune_unlocked(self, cutoff: float) -> None:
        stale_keys = []
        for key, dq in self._buckets.items():
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                stale_keys.append(key)
        for key in stale_keys:
            self._buckets.pop(key, None)

    def allow(self, client_key: str, *, now: float | None = None) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds). max_requests <= 0 disables rate limiting."""
        if self.max_requests <= 0:
            return True, 0
        ts = time.monotonic() if now is None else now
        cutoff = ts - self.window_seconds
        with self._lock:
            if client_key not in self._buckets and len(self._buckets) >= self.max_keys:
                self._prune_unlocked(cutoff)
                if len(self._buckets) >= self.max_keys:
                    # Evict the least-recently-updated key so memory stays strictly O(max_keys).
                    oldest_key = min(
                        self._buckets,
                        key=lambda k: self._buckets[k][-1] if self._buckets[k] else -1.0,
                    )
                    self._buckets.pop(oldest_key, None)

            q = self._buckets.get(client_key)
            if q is None:
                q = deque()
                self._buckets[client_key] = q
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (ts - q[0])) + 1)
                return False, retry_after
            q.append(ts)
            return True, 0
