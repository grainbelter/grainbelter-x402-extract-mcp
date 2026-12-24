"""Unit tests for the zero-token 2-minute VPS watchdog (`scripts/vps_watchdog.py`)."""

from __future__ import annotations

import configparser
from pathlib import Path
from typing import Any

import httpx

from scripts.vps_watchdog import WatchdogConfig, load_watchdog_state, run_watchdog_cycle

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_mock_client(routes: dict[str, tuple[int, Any]], posted: list[tuple[str, Any]]) -> httpx.Client:
    def _handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.method == "POST":
            body_text = request.content.decode("utf-8", errors="replace")
            posted.append((url, body_text))
            if url in routes:
                code, payload = routes[url]
                return httpx.Response(code, json=payload)
            return httpx.Response(200, json={"ok": True})
        if url in routes:
            code, payload = routes[url]
            if isinstance(payload, dict):
                return httpx.Response(code, json=payload)
            return httpx.Response(code, text=str(payload))
        return httpx.Response(404, text="not found")

    return httpx.Client(transport=httpx.MockTransport(_handler))


def test_watchdog_healthy_cycle_and_throttled_eth_gas_check(tmp_path: Path) -> None:
    state_path = tmp_path / "watchdog_state.json"
    posted: list[tuple[str, Any]] = []
    routes: dict[str, tuple[int, Any]] = {
        "http://127.0.0.1:11434/api/tags": (200, {"models": [{"name": "qwen2.5:3b"}]}),
        "http://127.0.0.1:8000/health": (200, {"status": "ok"}),
        "https://203-0-113-10.sslip.io/health": (200, {"status": "ok"}),
        "https://mainnet.base.org": (200, {"jsonrpc": "2.0", "id": 1, "result": hex(3_400_000_000_000_000)}),
    }
    cfg = WatchdogConfig(
        state_path=state_path,
        public_base_url="https://203-0-113-10.sslip.io",
        base_rpc_url="https://mainnet.base.org",
        pay_to_address="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
    )

    with _make_mock_client(routes, posted) as client:
        snap1 = run_watchdog_cycle(
            cfg,
            auto_heal=True,
            now=1_000_000,
            http_client=client,
            restarter=lambda u: (True, "restarted"),
            disk_pct_reader=lambda _p: 6.2,
            mem_mb_reader=lambda: 6700,
        )
        assert snap1["healthy"] is True
        assert snap1["services_healthy"] is True
        assert snap1["warnings"] == []
        assert snap1["restarted_this_cycle"] == []
        assert snap1["resources"]["hot_wallet_eth"] == 0.0034
        assert len(posted) == 1  # Single eth_getBalance RPC call

        # Second check 2 minutes later reuses cached gas balance (0 RPC spam)
        snap2 = run_watchdog_cycle(
            cfg,
            auto_heal=True,
            now=1_000_120,
            http_client=client,
            restarter=lambda u: (True, "restarted"),
            disk_pct_reader=lambda _p: 6.2,
            mem_mb_reader=lambda: 6700,
        )
        assert snap2["healthy"] is True
        assert len(posted) == 1


def test_watchdog_two_strike_dependency_ordered_auto_heal_and_cooldown(tmp_path: Path) -> None:
    state_path = tmp_path / "watchdog_heal.json"
    posted: list[tuple[str, Any]] = []
    restarted_units: list[str] = []

    # Simulate local MCP hanging (503), which also causes Caddy public /health to return 502.
    # Dependency awareness must restart ONLY x402-extract-mcp.service on strike 2, NOT caddy.service!
    routes: dict[str, tuple[int, Any]] = {
        "http://127.0.0.1:11434/api/tags": (200, {"models": []}),
        "http://127.0.0.1:8000/health": (503, "hung"),
        "https://203-0-113-10.sslip.io/health": (502, "bad gateway"),
    }
    cfg = WatchdogConfig(
        state_path=state_path,
        public_base_url="https://203-0-113-10.sslip.io",
        pay_to_address="",
        consecutive_strikes=2,
        restart_cooldown_seconds=300,
    )

    with _make_mock_client(routes, posted) as client:
        # Strike 1: records failure, does NOT restart yet
        s1 = run_watchdog_cycle(
            cfg,
            auto_heal=True,
            now=2_000_000,
            http_client=client,
            restarter=lambda u: (restarted_units.append(u) or True, "restarted"),
            disk_pct_reader=lambda _p: 10.0,
            mem_mb_reader=lambda: 4096,
        )
        assert s1["healthy"] is False
        assert restarted_units == []
        assert s1["consecutive_failures"]["x402-extract-mcp.service"] == 1
        assert s1["consecutive_failures"]["caddy.service"] == 0

        # Strike 2 (+120s): triggers auto-restart of x402-extract-mcp.service ONLY
        s2 = run_watchdog_cycle(
            cfg,
            auto_heal=True,
            now=2_000_120,
            http_client=client,
            restarter=lambda u: (restarted_units.append(u) or True, "restarted"),
            disk_pct_reader=lambda _p: 10.0,
            mem_mb_reader=lambda: 4096,
        )
        assert restarted_units == ["x402-extract-mcp.service"]
        assert s2["auto_restarts_total"] == 1
        assert s2["auto_restarts_24h"] == 1

        # Strike 3 (+120s, inside 300s cooldown): does NOT restart-storm
        run_watchdog_cycle(
            cfg,
            auto_heal=True,
            now=2_000_240,
            http_client=client,
            restarter=lambda u: (restarted_units.append(u) or True, "restarted"),
            disk_pct_reader=lambda _p: 10.0,
            mem_mb_reader=lambda: 4096,
        )
        assert restarted_units == ["x402-extract-mcp.service"]

        # Now MCP recovers, while Caddy alone fails twice -> restarts caddy.service on strike 2
        routes["http://127.0.0.1:8000/health"] = (200, {"status": "ok"})
        run_watchdog_cycle(
            cfg,
            auto_heal=True,
            now=2_000_360,
            http_client=client,
            restarter=lambda u: (restarted_units.append(u) or True, "restarted"),
            disk_pct_reader=lambda _p: 10.0,
            mem_mb_reader=lambda: 4096,
        )
        run_watchdog_cycle(
            cfg,
            auto_heal=True,
            now=2_000_480,
            http_client=client,
            restarter=lambda u: (restarted_units.append(u) or True, "restarted"),
            disk_pct_reader=lambda _p: 10.0,
            mem_mb_reader=lambda: 4096,
        )
        assert restarted_units == ["x402-extract-mcp.service", "caddy.service"]


def test_watchdog_low_gas_warning_and_future_ntfy_alert_hook(tmp_path: Path) -> None:
    state_path = tmp_path / "watchdog_alerts.json"
    posted: list[tuple[str, Any]] = []
    routes: dict[str, tuple[int, Any]] = {
        "http://127.0.0.1:11434/api/tags": (200, {"models": []}),
        "http://127.0.0.1:8000/health": (200, {"status": "ok"}),
        "https://203-0-113-10.sslip.io/health": (200, {"status": "ok"}),
        "https://mainnet.base.org": (200, {"jsonrpc": "2.0", "id": 1, "result": hex(100_000_000_000_000)}),  # 0.0001 ETH < 0.0005 ETH
    }
    cfg = WatchdogConfig(
        state_path=state_path,
        public_base_url="https://203-0-113-10.sslip.io",
        base_rpc_url="https://mainnet.base.org",
        pay_to_address="0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
        ntfy_topic="x402-private-test-topic",
    )

    with _make_mock_client(routes, posted) as client:
        snap = run_watchdog_cycle(
            cfg,
            auto_heal=False,
            now=3_000_000,
            http_client=client,
            disk_pct_reader=lambda _p: 20.0,
            mem_mb_reader=lambda: 2048,
        )
        assert snap["healthy"] is False
        assert any("low_hot_wallet_eth_gas" in w for w in snap["warnings"])
        assert "ntfy" in snap["alerts_sent"]
        assert any("https://ntfy.sh/x402-private-test-topic" == url for url, _ in posted)
        persisted = load_watchdog_state(state_path)
        assert persisted["total_checks"] == 1


def test_watchdog_systemd_units_are_valid() -> None:
    systemd_dir = REPO_ROOT / "deploy" / "systemd"
    svc_path = systemd_dir / "x402-watchdog.service"
    tmr_path = systemd_dir / "x402-watchdog.timer"
    assert svc_path.is_file() and tmr_path.is_file()

    svc_parser = configparser.ConfigParser(interpolation=None)
    svc_parser.read_string(svc_path.read_text(encoding="utf-8"))
    assert "vps_watchdog.py --auto-heal" in svc_parser["Service"]["ExecStart"]
    assert svc_parser["Service"]["ProtectHome"] == "true"

    tmr_parser = configparser.ConfigParser(interpolation=None)
    tmr_parser.read_string(tmr_path.read_text(encoding="utf-8"))
    assert tmr_parser["Timer"]["OnUnitActiveSec"] == "2min"
    assert tmr_parser["Timer"]["Persistent"] == "true"
    assert "/etc/agy-bridge.env" in svc_parser["Service"]["InaccessiblePaths"]


def test_watchdog_dual_domain_bridge_auto_heal_and_disk_vacuum(tmp_path: Path) -> None:
    state_path = tmp_path / "watchdog_dual.json"
    posted: list[tuple[str, Any]] = []
    restarted: list[str] = []
    disk_state = {"pct": 89.0, "vacuumed": 0}

    routes: dict[str, tuple[int, Any]] = {
        "http://127.0.0.1:11434/api/tags": (200, {"models": []}),
        "http://127.0.0.1:8000/health": (200, {"status": "ok"}),
        "https://ai-agentz.com/health": (200, {"status": "ok"}),
        "http://127.0.0.1:8005/health": (503, "bridge_down"),
        "https://mcpmultitool.com/bridge/health": (502, "bad_gateway"),
    }
    cfg = WatchdogConfig(
        state_path=state_path,
        public_base_url="https://ai-agentz.com",
        bridge_local_health_url="http://127.0.0.1:8005/health",
        bridge_public_base_url="https://mcpmultitool.com",
        bridge_data_dir=tmp_path / "bridge_data",
        pay_to_address="",
        consecutive_strikes=2,
        check_bridge=True,
    )

    def fake_vacuum() -> tuple[bool, str]:
        disk_state["vacuumed"] += 1
        disk_state["pct"] = 45.0
        return True, "freed 200M"

    with _make_mock_client(routes, posted) as client:
        # Strike 1: bridge down -> disk auto-vacuums from 89% to 45% immediately, bridge not restarted yet, caddy strikes=0
        s1 = run_watchdog_cycle(
            cfg,
            auto_heal=True,
            now=4_000_000,
            http_client=client,
            restarter=lambda u: (restarted.append(u) or True, "restarted"),
            disk_pct_reader=lambda _p: disk_state["pct"],
            mem_mb_reader=lambda: 2048,
            disk_vacuumer=fake_vacuum,
        )
        assert disk_state["vacuumed"] == 1
        assert s1["resources"]["disk_used_pct"] == 45.0
        assert s1["warnings"] == []
        assert s1["consecutive_failures"]["agy-bridge-mcp.service"] == 1
        assert s1["consecutive_failures"]["caddy.service"] == 0
        assert restarted == []

        # Strike 2: restarts ONLY agy-bridge-mcp.service (NOT caddy.service or x402-extract-mcp.service)
        s2 = run_watchdog_cycle(
            cfg,
            auto_heal=True,
            now=4_000_120,
            http_client=client,
            restarter=lambda u: (restarted.append(u) or True, "restarted"),
            disk_pct_reader=lambda _p: disk_state["pct"],
            mem_mb_reader=lambda: 2048,
            disk_vacuumer=fake_vacuum,
        )
        assert restarted == ["agy-bridge-mcp.service"]
        assert s2["probes"]["bridge_local"]["ok"] is False
        assert s2["probes"]["mcp_local"]["ok"] is True
