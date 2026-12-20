"""Tests for the hybrid Antigravity + OpenCode + Colab GPU (L4/A100) workflow & auto-router."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import types
from pathlib import Path
from unittest import mock

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_PATH = REPO_ROOT / "scripts" / "opencode_mcp_bridge.py"
CLI_PATH = REPO_ROOT / "scripts" / "colab_gpu_cli.py"
SETUP_SH_PATH = REPO_ROOT / "scripts" / "setup_tinyoffice.sh"
ROUTER_RULE_PATH = REPO_ROOT / "scripts" / "auto-model-router.md"
HOOK_PATH = REPO_ROOT / "scripts" / "router_telemetry_hook.py"
HUD_PATH = REPO_ROOT / "scripts" / "router_hud_overlay.py"
OFFLINE_PATH = REPO_ROOT / "scripts" / "offline_mode.py"


def _install_fastmcp_stub_if_missing() -> None:
    """Provide a minimal FastMCP stub only when pytest runs outside the MCP venv."""
    try:
        import fastmcp  # noqa: F401
        return
    except ModuleNotFoundError:
        pass

    stub = types.ModuleType("fastmcp")

    class _FakeFastMCP:
        def __init__(self, name: str) -> None:
            self.name = name
            self.tools: list[str] = []
            self.resources: list[str] = []

        def tool(self, *args, **kwargs):
            def _decorator(fn):
                self.tools.append(fn.__name__)
                return fn

            return _decorator

        def resource(self, uri: str, *args, **kwargs):
            def _decorator(fn):
                self.resources.append(uri)
                return fn

            return _decorator

        def run(self) -> None:
            return None

    stub.FastMCP = _FakeFastMCP  # type: ignore[attr-defined]
    sys.modules["fastmcp"] = stub


def _load_bridge():
    _install_fastmcp_stub_if_missing()
    spec = importlib.util.spec_from_file_location("opencode_mcp_bridge_test", str(BRIDGE_PATH))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_cli():
    spec = importlib.util.spec_from_file_location("colab_gpu_cli_test", str(CLI_PATH))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_hook():
    spec = importlib.util.spec_from_file_location("router_telemetry_hook_test", str(HOOK_PATH))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture()
def bridge(tmp_path: Path):
    mod = _load_bridge()
    mod.STATE_FILE = tmp_path / "colab_ollama_state.json"
    mod.TUNNEL_LOG_FILE = tmp_path / "colab_ollama_tunnel.log"
    mod.ROUTER_EVENTS_FILE = tmp_path / "router_events.jsonl"
    return mod


# ---------------------------------------------------------------------------
# 1. Input validation, SSH percent escaping & hardware/CU parsing
# ---------------------------------------------------------------------------


def test_validate_session_and_model_names(bridge) -> None:
    for good_s in ("ollama-coder", "a", "my_sess.01-test"):
        assert bridge._validate_session_name(good_s) == good_s
    for bad_s in ("", "-rf", "--force", "bad session", "a;id", "$(whoami)", "a" * 65, "foo/bar"):
        with pytest.raises(ValueError):
            bridge._validate_session_name(bad_s)

    for good_m in ("qwen3-coder:30b", "colab-ollama/qwen3-coder:30b", "ollama/huihui_ai/qwen3.5-abliterated:9b"):
        assert bridge._validate_model_name(good_m) == good_m
    for bad_m in ("", "-m", "--evil", "bad model", "a\nb", "a;ls", "x" * 129):
        with pytest.raises(ValueError):
            bridge._validate_model_name(bad_m)

    assert bridge._validate_pull_models(["qwen3-coder:30b"]) == ["qwen3-coder:30b"]
    with pytest.raises(ValueError):
        bridge._validate_pull_models("qwen3-coder:30b")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        bridge._validate_pull_models(["--bad"])


def test_escape_ssh_percent_and_model_routing_and_hardware_parser(bridge) -> None:
    assert bridge._escape_ssh_percent("/tmp/100%dir/%h") == "/tmp/100%%dir/%%h"
    assert bridge._route_model_for_colab("ollama/qwen3-coder:30b") == "colab-ollama/qwen3-coder:30b"
    assert bridge._route_model_for_colab("ollama-fast/qwen3.5:4b") == "colab-ollama/qwen3.5:4b"
    assert bridge._route_model_for_colab("colab-ollama/devstral:24b") == "colab-ollama/devstral:24b"

    assert bridge._parse_hardware_from_status("[s] id | Hardware: L4 | Shape: Standard") == "L4"
    assert bridge._parse_hardware_from_status("[s] id | Hardware: NVIDIA A100 | Shape: High-RAM") == "A100"
    assert bridge._parse_hardware_from_status("[s] id | Hardware: CPU | Status: IDLE") == "CPU"
    assert bridge._parse_colab_cu_balance("Current balance: 1,506.37 compute units") == 1506.37


def test_mcp_tools_reject_invalid_session_cleanly(bridge) -> None:
    r1 = json.loads(bridge.ensure_colab_ollama(gpu="L4", session="--evil"))
    assert r1["ok"] is False and r1["stage"] == "validation"
    r2 = json.loads(bridge.colab_ollama_status(session="bad session"))
    assert r2["ok"] is False
    r3 = json.loads(bridge.stop_colab_ollama(session="-x"))
    assert r3["ok"] is False
    r4 = json.loads(bridge.get_usage_and_budget(session="a;id"))
    assert r4["ok"] is False
    r5 = json.loads(bridge.smart_route_and_execute("hi", "/tmp", session="-s"))
    assert r5["executed"] is False and r5["ok"] is False
    r6 = json.loads(bridge.delegate_to_opencode("hi", "/tmp", model="--bad"))
    assert r6["exit_code"] == 2


# ---------------------------------------------------------------------------
# 2. agy usage quota parser hardening
# ---------------------------------------------------------------------------


def test_extract_min_percentage_hardening(bridge) -> None:
    # Booleans must be ignored even though isinstance(True, int) is True in Python.
    assert bridge._extract_min_percentage({"quota_available": False, "ok": True}) is None
    # Non-percentage counters must be ignored.
    assert bridge._extract_min_percentage(
        {"remaining_credits": 10, "remaining_seconds": 30, "remaining_requests": 1, "limit": 50}
    ) is None
    # Remaining percent values.
    assert bridge._extract_min_percentage(
        {"groups": [{"remainingPercent": 72}, {"remainingPercent": 18.5}]}
    ) == 18.5
    # usedPercent must invert to remaining (100 - 12 = 88).
    assert bridge._extract_min_percentage({"usedPercent": 12}) == 88.0
    # 0..1 ratio keys scale to 0..100 (and invert if used).
    assert bridge._extract_min_percentage({"remaining_ratio": 0.25}) == 25.0
    assert bridge._extract_min_percentage({"used_ratio": 0.85}) == pytest.approx(15.0)
    # String parsing inverts "% used" and preserves "% remaining".
    assert bridge._extract_min_percentage("Gemini Pro: 64% remaining\nClaude: 85% used") == 15.0
    assert bridge._extract_min_percentage("Error: 100% failed") == 100.0


def test_query_agy_usage_ignores_nonzero_exit_output(bridge) -> None:
    fake_proc = subprocess.CompletedProcess(
        args=["agy", "usage", "--json"],
        returncode=1,
        stdout="",
        stderr="Auth failed (0% valid)",
    )
    with (
        mock.patch.object(bridge, "_resolve_binary", return_value="/usr/bin/agy"),
        mock.patch.object(bridge.subprocess, "run", return_value=fake_proc),
    ):
        res = bridge._query_agy_usage()
    assert res["available"] is True
    assert res["min_remaining_pct"] is None
    assert "Auth failed" in res["error"]


# ---------------------------------------------------------------------------
# 3. Orphan VM rollback, stop safety, state atomicity & GPU switch logic
# ---------------------------------------------------------------------------


def test_orphan_vm_cleanup_on_bootstrap_tunnel_and_new_timeout(bridge) -> None:
    # A) Bootstrap failure -> stops newly created VM and clears state
    calls: list[list[str]] = []

    def fake_colab_ok(colab_bin, args, auth_mode="oauth2", input_text=None, timeout=120):
        calls.append(args)
        if args[:2] == ["status", "-s"]:
            return 1, "", "Session 's1' not found."
        return 0, "ok", ""

    with (
        mock.patch.object(bridge, "_resolve_colab_binary", return_value="/usr/bin/colab"),
        mock.patch.object(bridge, "_run_colab", side_effect=fake_colab_ok),
        mock.patch.object(bridge, "_bootstrap_ollama_on_colab", return_value=(1, "", "boom")),
    ):
        r = bridge._ensure_colab_ollama_impl(gpu="L4", session="s1", pull_models=[])
    assert r["ok"] is False and r["stage"] == "bootstrap_ollama" and r["cleaned_up_vm"] is True
    assert calls[-1] == ["stop", "-s", "s1"]
    assert not bridge.STATE_FILE.exists()

    # B) Tunnel failure with auto_cleanup_on_failure=False -> retains VM & state
    calls.clear()
    with (
        mock.patch.object(bridge, "_resolve_colab_binary", return_value="/usr/bin/colab"),
        mock.patch.object(bridge, "_run_colab", side_effect=fake_colab_ok),
        mock.patch.object(bridge, "_bootstrap_ollama_on_colab", return_value=(0, "{}", "")),
        mock.patch.object(bridge, "_start_ssh_tunnel", return_value=(None, "tunnel failed")),
    ):
        r2 = bridge._ensure_colab_ollama_impl(
            gpu="L4", session="s1", pull_models=[], auto_cleanup_on_failure=False
        )
    assert r2["ok"] is False and r2["stage"] == "ssh_tunnel" and r2["cleaned_up_vm"] is False
    assert ["stop", "-s", "s1"] not in calls
    assert bridge._load_state("s1")["setup_error"] == "ssh_tunnel"

    # C) colab new timeout (rc=124) -> issues best-effort stop
    calls.clear()

    def fake_colab_timeout(colab_bin, args, auth_mode="oauth2", input_text=None, timeout=120):
        calls.append(args)
        if args[:2] == ["status", "-s"]:
            return 1, "", "Session 's2' not found."
        if args[:2] == ["new", "-s"]:
            return 124, "", "Timed out"
        return 0, "stopped", ""

    with (
        mock.patch.object(bridge, "_resolve_colab_binary", return_value="/usr/bin/colab"),
        mock.patch.object(bridge, "_run_colab", side_effect=fake_colab_timeout),
    ):
        r3 = bridge._ensure_colab_ollama_impl(gpu="A100", session="s2", pull_models=[])
    assert r3["ok"] is False and r3["exit_code"] == 124 and r3["timeout_cleanup_attempted"] is True
    assert calls[-1] == ["stop", "-s", "s2"]


def test_stop_colab_retains_state_on_failure(bridge) -> None:
    bridge._save_state({"session": "s1", "gpu": "A100", "tunnel_pid": None}, session="s1")
    with (
        mock.patch.object(bridge, "_resolve_colab_binary", return_value="/usr/bin/colab"),
        mock.patch.object(bridge, "_run_colab", return_value=(1, "", "network error")),
    ):
        res = json.loads(bridge.stop_colab_ollama(session="s1"))
    assert res["ok"] is False
    retained = bridge._load_state("s1")
    assert retained["gpu"] == "A100" and "network error" in retained["stop_error"]

    # Confirming session is gone clears state cleanly.
    with (
        mock.patch.object(bridge, "_resolve_colab_binary", return_value="/usr/bin/colab"),
        mock.patch.object(bridge, "_run_colab", return_value=(0, "Session terminated.", "")),
    ):
        res2 = json.loads(bridge.stop_colab_ollama(session="s1"))
    assert res2["ok"] is True
    assert bridge._load_state("s1") == {}


def test_per_session_state_isolation_and_legacy_upgrade(bridge) -> None:
    bridge.STATE_FILE.write_text(json.dumps({"session": "legacy", "gpu": "L4"}), encoding="utf-8")
    assert bridge._load_state("legacy")["gpu"] == "L4"

    bridge._save_state({"session": "job-a", "gpu": "L4"}, session="job-a")
    bridge._save_state({"session": "job-b", "gpu": "A100"}, session="job-b")
    assert bridge._load_state("job-a")["gpu"] == "L4"
    assert bridge._load_state("job-b")["gpu"] == "A100"
    bridge._clear_state("job-a")
    assert bridge._load_state("job-a") == {}
    assert bridge._load_state("job-b")["gpu"] == "A100"


def test_live_l4_to_a100_switch_and_stop_failure_abort(bridge) -> None:
    calls: list[list[str]] = []
    live = {"gpu": "L4"}

    def fake_colab(colab_bin, args, auth_mode="oauth2", input_text=None, timeout=120):
        calls.append(args)
        if args[:2] == ["status", "-s"]:
            return (0, f"Hardware: NVIDIA {live['gpu']} | Status: IDLE", "") if live["gpu"] else (1, "", "Session not found")
        if args[:2] == ["stop", "-s"]:
            live["gpu"] = None
            return 0, "Session terminated.", ""
        if args[:2] == ["new", "-s"]:
            live["gpu"] = args[args.index("--gpu") + 1]
            return 0, "Created", ""
        return 0, "ok", ""

    with (
        mock.patch.object(bridge, "_resolve_colab_binary", return_value="/usr/bin/colab"),
        mock.patch.object(bridge, "_run_colab", side_effect=fake_colab),
        mock.patch.object(bridge, "_bootstrap_ollama_on_colab", return_value=(0, "{}", "")),
        mock.patch.object(bridge, "_start_ssh_tunnel", return_value=(99999, None)),
        mock.patch.object(bridge, "_is_bridge_tunnel_pid", return_value=True),
        mock.patch.object(bridge, "_query_colab_ollama_tags", return_value=(True, ["qwen3-coder:30b"], None)),
        mock.patch.object(bridge.time, "sleep", return_value=None),
    ):
        # Empty STATE_FILE + live L4 -> switching to A100 stops L4 BEFORE new A100
        r = bridge._ensure_colab_ollama_impl(gpu="A100", session="ollama-coder", pull_models=[])
        assert r["ok"] is True and r["gpu"] == "A100" and r["switched_from"] == "L4"
        assert calls == [
            ["status", "-s", "ollama-coder"],
            ["stop", "-s", "ollama-coder"],
            ["new", "-s", "ollama-coder", "--gpu", "A100"],
        ]

        # Fast-path reuse of A100 makes zero colab CLI calls
        calls.clear()
        r_reuse = bridge._ensure_colab_ollama_impl(gpu="A100", session="ollama-coder", pull_models=[])
        assert r_reuse["reused"] is True and calls == []

        # Stop failure during switch MUST abort before calling `colab new` (no double-billing)
        bridge._clear_state("ollama-coder")
        calls.clear()

        def fake_stop_fail(colab_bin, args, auth_mode="oauth2", input_text=None, timeout=120):
            calls.append(args)
            if args[:2] == ["status", "-s"]:
                return 0, "Hardware: A100 | Status: IDLE", ""
            return 1, "", "stop failed"

        with mock.patch.object(bridge, "_run_colab", side_effect=fake_stop_fail):
            r_abort = bridge._ensure_colab_ollama_impl(gpu="L4", session="ollama-coder", pull_models=[], high_mem=True)
        assert r_abort["ok"] is False and r_abort["stage"] == "colab_stop_before_switch"
        assert not any(c[:2] == ["new", "-s"] for c in calls)

        # L4 ignores --high-mem
        calls.clear()
        live["gpu"] = None
        r_l4 = bridge._ensure_colab_ollama_impl(gpu="L4", session="ollama-coder", pull_models=[], high_mem=True)
        assert r_l4["ok"] is True
        assert ["new", "-s", "ollama-coder", "--gpu", "L4"] in calls
        assert not any("--high-mem" in c for c in calls)


def test_delegate_checks_opencode_before_colab_and_pulls_fallback(bridge, tmp_path: Path) -> None:
    # Missing opencode binary MUST fail before allocating any billable Colab VM.
    with (
        mock.patch.object(bridge, "_resolve_opencode_binary", side_effect=FileNotFoundError("no opencode")),
        mock.patch.object(bridge, "_ensure_colab_ollama_impl") as m_ensure,
    ):
        res = json.loads(bridge.delegate_to_opencode("do task", str(tmp_path), gpu="A100"))
    assert res["exit_code"] == 127
    assert m_ensure.call_count == 0

    # Fallback devstral:24b is auto-pulled on Colab when missing before retry.
    seen_models: list[str] = []

    def fake_run_oc(opencode_bin, model, prompt, workspace_path):
        seen_models.append(model)
        return (1, "", "primary fail", False) if len(seen_models) == 1 else (0, "fallback ok", "", False)

    with (
        mock.patch.object(bridge, "_resolve_opencode_binary", return_value="/usr/bin/opencode"),
        mock.patch.object(bridge, "_resolve_colab_binary", return_value="/usr/bin/colab"),
        mock.patch.object(bridge, "_ensure_colab_ollama_impl", return_value={"ok": True, "gpu": "L4"}) as m_ensure,
        mock.patch.object(bridge, "_query_colab_ollama_tags", return_value=(True, ["qwen3-coder:30b"], None)),
        mock.patch.object(bridge, "_run_colab_fallback_pull", return_value=(0, "pulled", "")) as m_pull,
        mock.patch.object(bridge, "_run_opencode", side_effect=fake_run_oc),
    ):
        res2 = json.loads(bridge.delegate_to_opencode("refactor", str(tmp_path), gpu="L4", session="custom-s1"))
    assert res2["exit_code"] == 0 and res2["fallback_used"] is True
    assert res2["model_succeeded"] == "colab-ollama/devstral:24b"
    assert m_ensure.call_args.kwargs["session"] == "custom-s1"
    m_pull.assert_called_once_with("/usr/bin/colab", "custom-s1", "oauth2", "devstral:24b")


# ---------------------------------------------------------------------------
# 4. Full routing matrix, auth fail-closed, session propagation & A100->L4 fallback
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("posture", "complexity", "colab_authed", "cu_balance", "local_fast", "local_cpu", "expected_tier", "expected_gpu"),
    [
        ("NORMAL", "architect", True, 1500.0, True, True, "antigravity", None),
        ("CONSERVE", "architect", True, 1500.0, True, True, "antigravity", None),
        ("OFFLOAD_ONLY", "architect", True, 1500.0, True, True, "colab_a100", "A100"),
        ("OFFLOAD_ONLY", "architect", False, None, True, False, "local_fast", None),
        ("NORMAL", "light", True, 1500.0, True, True, "local_fast", None),
        ("NORMAL", "light", True, 1500.0, False, True, "local_cpu", None),
        ("NORMAL", "medium", True, 1500.0, True, True, "colab_l4", "L4"),
        ("NORMAL", "medium", False, None, True, True, "local_fast", None),
        ("NORMAL", "medium", False, None, False, True, "local_cpu", None),
        ("CONSERVE", "medium", True, 80.0, True, True, "local_fast", None),
        ("NORMAL", "heavy", True, 1500.0, True, True, "colab_a100", "A100"),
        ("NORMAL", "heavy", True, 75.0, True, True, "colab_l4", "L4"),
        ("NORMAL", "heavy", False, None, False, False, "antigravity", None),
    ],
)
def test_routing_matrix(
    bridge,
    posture: str,
    complexity: str,
    colab_authed: bool,
    cu_balance: float | None,
    local_fast: bool,
    local_cpu: bool,
    expected_tier: str,
    expected_gpu: str | None,
) -> None:
    budget = {
        "posture": posture,
        "colab": {
            "cli_available": True,
            "authenticated": colab_authed,
            "cu_balance": cu_balance,
            "cu_low": (cu_balance is not None and cu_balance < 100.0),
            "live_gpu": None,
            "colab_ollama_reachable": False,
        },
        "local_fast": {"port": 11435, "reachable": local_fast, "models": []},
        "local_cpu": {"port": 11434, "reachable": local_cpu, "models": []},
    }
    decision = bridge._classify_task_and_choose_route("sample task", budget, complexity=complexity)
    assert decision["tier"] == expected_tier
    assert decision["gpu"] == expected_gpu


def test_smart_route_a100_capacity_fallback_and_session_propagation(bridge, tmp_path: Path) -> None:
    budget = {
        "posture": "NORMAL",
        "colab": {
            "cli_available": True,
            "authenticated": True,
            "cu_balance": 1500.0,
            "cu_low": False,
            "live_gpu": None,
            "colab_ollama_reachable": False,
        },
        "local_fast": {"port": 11435, "reachable": True, "models": ["qwen3.5:4b"]},
        "local_cpu": {"port": 11434, "reachable": True, "models": []},
    }
    delegate_calls: list[dict] = []

    def fake_delegate(**kwargs):
        delegate_calls.append(kwargs)
        if kwargs["gpu"] == "A100":
            return json.dumps({
                "exit_code": 1,
                "model_succeeded": None,
                "colab_setup": {"ok": False, "stage": "colab_new", "stderr": "capacity busy"},
            })
        return json.dumps({
            "exit_code": 0,
            "model_succeeded": "colab-ollama/qwen3-coder:30b",
            "colab_setup": {"ok": True, "gpu": "L4"},
        })

    with (
        mock.patch.object(bridge, "_collect_usage_and_budget", return_value=budget),
        mock.patch.object(bridge, "delegate_to_opencode", side_effect=fake_delegate),
        mock.patch.object(bridge, "stop_colab_ollama", return_value=json.dumps({"ok": True})) as m_stop,
    ):
        res = json.loads(
            bridge.smart_route_and_execute(
                "Run a large refactor across the entire codebase at 64k context",
                str(tmp_path),
                auto_stop_colab=True,
                session="sprint-42",
            )
        )

    assert res["executed"] is True
    assert res["a100_fallback_to_l4"] is True
    assert res["execution"]["model_succeeded"] == "colab-ollama/qwen3-coder:30b"
    assert [c["gpu"] for c in delegate_calls] == ["A100", "L4"]
    assert all(c["session"] == "sprint-42" for c in delegate_calls)
    m_stop.assert_called_once_with(session="sprint-42", auth_mode="oauth2")


# ---------------------------------------------------------------------------
# 5. CLI, installer script, router rule & live stdio MCP JSON-RPC checks
# ---------------------------------------------------------------------------


def test_colab_gpu_cli_rejects_bad_session_and_non_tty_interactive(monkeypatch) -> None:
    cli = _load_cli()
    assert cli.main(["--session", "bad;session", "banner"]) == 2
    with pytest.raises(SystemExit) as bad_flag:
        cli.main(["--session", "--evil", "banner"])
    assert bad_flag.value.code == 2

    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    with pytest.raises(SystemExit) as exc:
        cli.main(["auth"])
    assert exc.value.code == 2


def test_setup_script_and_router_rule_invariants() -> None:
    bash_check = subprocess.run(["bash", "-n", str(SETUP_SH_PATH)], capture_output=True, text=True)
    assert bash_check.returncode == 0, bash_check.stderr

    sh_text = SETUP_SH_PATH.read_text(encoding="utf-8")
    assert 'SHELL_CMD="cd \'$WORKDIR\'' not in sh_text
    assert 'cd -- "$1" && "$2" banner' in sh_text
    assert "/tmp/*" in sh_text and "/var/tmp/*" in sh_text
    assert "keyrings.alt" not in sh_text.split("Tip:")[0]
    assert "JSONDecodeError" in sh_text and "Refusing to overwrite" in sh_text

    rule_text = ROUTER_RULE_PATH.read_text(encoding="utf-8")
    assert rule_text.startswith("---\ntrigger: always_on\n")
    assert "auto_stop_colab=True" in rule_text
    assert "colab repl" in rule_text

    bridge_text = BRIDGE_PATH.read_text(encoding="utf-8")
    compile(bridge_text, str(BRIDGE_PATH), "exec")
    # Ensure bootstrap Python script compiles cleanly too.
    mod = _load_bridge()
    captured = {}

    def _capture(colab_bin, args, auth_mode="oauth2", input_text=None, timeout=120):
        captured["py"] = input_text
        return 0, "{}", ""

    with mock.patch.object(mod, "_run_colab", side_effect=_capture):
        mod._bootstrap_ollama_on_colab("colab", "ollama-coder", "oauth2", ["qwen3-coder:30b"])
    compile(captured["py"], "<colab_bootstrap>", "exec")
    assert "stdin=subprocess.DEVNULL" in captured["py"]
    assert "ollama_models_dir" in captured["py"]


def test_live_stdio_mcp_jsonrpc_handshake() -> None:
    mcp_python = Path.home() / ".gemini" / "mcp-venv" / "bin" / "python"
    if not mcp_python.is_file():
        pytest.skip("~/.gemini/mcp-venv/bin/python not present")
    check_fastmcp = subprocess.run(
        [str(mcp_python), "-c", "import fastmcp"],
        capture_output=True,
        text=True,
    )
    if check_fastmcp.returncode != 0:
        pytest.skip("fastmcp not installed in ~/.gemini/mcp-venv")

    proc = subprocess.Popen(
        [str(mcp_python), str(BRIDGE_PATH)],
        env=os.environ.copy(),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdin and proc.stdout
        proc.stdin.write(
            json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1.0"},
                },
            }) + "\n"
        )
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}) + "\n")
        proc.stdin.flush()

        tools = []
        while True:
            line = proc.stdout.readline()
            assert line, "MCP server closed stdout before tools/list response"
            msg = json.loads(line)
            if msg.get("id") == 2:
                tools = [t["name"] for t in msg["result"]["tools"]]
                break
        assert set(tools) == {
            "ensure_colab_ollama",
            "colab_ollama_status",
            "stop_colab_ollama",
            "delegate_to_opencode",
            "get_usage_and_budget",
            "smart_route_and_execute",
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


# ---------------------------------------------------------------------------
# 8. Always-On Lower-Right Corner Widget & Antigravity Telemetry Hook
# ---------------------------------------------------------------------------


def test_router_telemetry_hook_dedup_switch_and_redaction(tmp_path: Path) -> None:
    hook = _load_hook()
    hook.EVENTS_FILE = tmp_path / "router_events.jsonl"
    hook.HOOK_STATE_FILE = tmp_path / "router_hook_state.json"

    # Turn 0 logs once and redacts secret tokens in user input
    logged = hook.process_hook_payload({
        "hookEventName": "PreInvocation",
        "conversationId": "conv-1",
        "modelName": "gemini-4-neon-high",
        "invocationNum": 0,
        "lastUserInput": "Check token ghp_1234567890abcdef123456 and review architecture",
    })
    assert logged is True

    # Follow-up invocation with same model is deduplicated
    assert hook.process_hook_payload({
        "hookEventName": "PreInvocation",
        "conversationId": "conv-1",
        "modelName": "gemini-4-neon-high",
        "invocationNum": 1,
        "lastUserInput": "Check token ghp_1234567890abcdef123456 and review architecture",
    }) is False

    # Mid-turn Orchestrator switch (Neon -> Helium) IS logged
    assert hook.process_hook_payload({
        "hookEventName": "PreInvocation",
        "conversationId": "conv-1",
        "modelName": "gemini-4-helium-high",
        "invocationNum": 2,
        "lastUserInput": "Check token ghp_1234567890abcdef123456 and review architecture",
    }) is True

    # Stop resets per-conversation state cleanly
    assert hook.process_hook_payload({
        "hookEventName": "Stop",
        "conversationId": "conv-1",
        "terminationReason": "NO_TOOL_CALL",
    }) is False

    lines = [json.loads(ln) for ln in hook.EVENTS_FILE.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 2
    assert lines[0]["target"] == "antigravity"
    assert "ghp_1234567890abcdef123456" not in lines[0]["task_preview"]
    assert "[REDACTED]" in lines[0]["task_preview"]
    assert "model switch" in lines[1]["reason"]

    # CLI execution on malformed stdin fails open (stdout == "{}" and exit == 0)
    res = subprocess.run(
        [sys.executable, str(HOOK_PATH)],
        input="{not valid json",
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0
    assert res.stdout.strip() == "{}"


def test_smart_route_logs_single_event_no_duplicate(bridge, tmp_path: Path) -> None:
    budget = {
        "posture": "NORMAL",
        "antigravity": {"min_remaining_pct": 90.0},
        "colab": {
            "cli_available": True,
            "authenticated": True,
            "cu_balance": 1200.0,
            "cu_low": False,
            "live_gpu": None,
            "colab_ollama_reachable": False,
        },
        "local_fast": {"port": 11435, "reachable": True, "models": ["qwen3.5:4b"]},
        "local_cpu": {"port": 11434, "reachable": True, "models": []},
    }
    with (
        mock.patch.object(bridge, "_collect_usage_and_budget", return_value=budget),
        mock.patch.object(bridge, "_resolve_opencode_binary", return_value="/usr/bin/opencode"),
        mock.patch.object(bridge, "_run_opencode", return_value=(0, "ok", "", False)),
    ):
        out = json.loads(
            bridge.smart_route_and_execute(
                task="Add docstrings to helper",
                workspace_dir=str(tmp_path),
                complexity="light",
            )
        )
        assert out["executed"] is True

    events = bridge._read_router_event_list()
    assert len(events) == 1
    assert events[0]["target"] == "local"
    assert events[0]["model"] == "ollama-fast/qwen3.5:4b"
    assert events[0]["status"] == "ok"


def test_router_hud_overlay_read_latest_route_and_cli_once(tmp_path: Path) -> None:
    spec = importlib.util.spec_from_file_location("router_hud_overlay_test", str(HUD_PATH))
    assert spec and spec.loader
    hud = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hud)

    ev_file = tmp_path / "router_events.jsonl"
    st_file = tmp_path / "colab_ollama_state.json"

    # Empty state returns idle
    idle = hud.read_latest_route(ev_file, st_file, tmp_path / "offline_mode.json")
    assert idle["target"] == "idle"
    assert idle["where"] == "IDLE"

    # Skips 'stopped' markers and formats provider/model cleanly
    ev_file.write_text(
        json.dumps({"target": "colab", "gpu": "L4", "model": "colab-ollama/qwen3-coder:30b", "status": "ok"}) + "\n"
        + json.dumps({"target": "colab", "gpu": "L4", "model": "Colab L4 VM stopped", "status": "stopped"}) + "\n",
        encoding="utf-8",
    )
    info = hud.read_latest_route(ev_file, st_file, tmp_path / "offline_mode.json")
    assert info["target"] == "colab"
    assert info["where"] == "L4"
    assert info["text"] == "colab-ollama qwen3-coder:30b"

    # Local fast formats with port
    ev_file.write_text(
        json.dumps({"target": "local", "port": 11435, "model": "ollama-fast/qwen3.5:4b", "status": "ok"}) + "\n",
        encoding="utf-8",
    )
    local_info = hud.read_latest_route(ev_file, st_file, tmp_path / "offline_mode.json")
    assert local_info["target"] == "local"
    assert local_info["where"] == ":11435"
    assert local_info["text"] == "ollama-fast qwen3.5:4b"

    # CLI --once exits cleanly with JSON output
    res = subprocess.run([sys.executable, str(HUD_PATH), "--once"], capture_output=True, text=True, check=False)
    assert res.returncode == 0
    parsed = json.loads(res.stdout)
    assert "where" in parsed and "text" in parsed


def _load_offline():
    spec = importlib.util.spec_from_file_location("offline_mode_test", str(OFFLINE_PATH))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_offline_pick_route_prefers_colab_then_fast_then_cpu() -> None:
    off = _load_offline()
    served = {
        11436: {"qwen3-coder:30b"},
        11435: {"qwen3.5:4b"},
        11434: {"huihui_ai/qwen3.5-abliterated:9b"},
    }
    route = off.pick_route(lambda port: served.get(port))
    assert route["target"] == "colab"
    assert route["model"] == "colab-ollama/qwen3-coder:30b"
    assert route["base_url"] == "http://127.0.0.1:11436/v1"

    served.pop(11436)
    route = off.pick_route(lambda port: served.get(port))
    assert route["model"] == "ollama-fast/qwen3.5:4b" and route["port"] == 11435

    served.pop(11435)
    route = off.pick_route(lambda port: served.get(port))
    assert route["model"] == "ollama/huihui_ai/qwen3.5-abliterated:9b" and route["target"] == "local"

    # Colab up but model not pulled yet -> devstral fallback; nothing reachable -> None
    assert off.pick_route(lambda p: {"devstral:24b"} if p == 11436 else None)["model"] == "colab-ollama/devstral:24b"
    assert off.pick_route(lambda p: None) is None


def test_offline_agent_and_terminal_commands(tmp_path: Path) -> None:
    off = _load_offline()
    route = {"model": "colab-ollama/qwen3-coder:30b", "model_name": "qwen3-coder:30b",
             "base_url": "http://127.0.0.1:11436/v1"}
    argv = off.build_agent_argv(route, tmp_path, opencode_bin="/x/opencode")
    assert argv[0] == "env"
    assert json.loads(argv[1].split("=", 1)[1]) == {"model": "colab-ollama/qwen3-coder:30b"}
    assert argv[2:4] == ["/x/opencode", "--standalone"]
    assert "--prompt" in argv and argv[-1] == str(tmp_path)
    assert "AGENTS.md" in argv[argv.index("--prompt") + 1]

    resumed = off.build_agent_argv(route, tmp_path, resume=True, opencode_bin="/x/opencode")
    assert "--continue" in resumed and "--prompt" not in resumed

    sdk = off.build_agent_argv(route, tmp_path, use_sdk=True)
    assert "sdk-repl" in sdk and "qwen3-coder:30b" in sdk and "http://127.0.0.1:11436/v1" in sdk

    term = off.build_terminal_argv(argv, tmp_path, which=lambda n: "/usr/bin/" + n if n == "gnome-terminal" else None)
    assert term[0] == "gnome-terminal" and "--" in term and term[-len(argv):] == argv
    inline = off.build_terminal_argv(argv, tmp_path, which=lambda n: None)
    assert inline[0] == "bash" and inline[-len(argv):] == argv


def test_offline_toggle_state_events_and_widget(tmp_path: Path, monkeypatch) -> None:
    off = _load_offline()
    state_f = tmp_path / "offline_mode.json"
    events_f = tmp_path / "router_events.jsonl"
    monkeypatch.setattr(off, "OFFLINE_STATE_FILE", state_f)
    monkeypatch.setattr(off, "ROUTER_EVENTS_FILE", events_f)
    monkeypatch.setattr(off, "_notify", lambda *a, **k: None)
    monkeypatch.setattr(off, "probe_ollama", lambda port, timeout=1.5: {"qwen3.5:4b"} if port == 11435 else None)
    # default args captured at def time -> rebind helpers to temp paths
    monkeypatch.setattr(off, "load_state", lambda path=state_f: json.loads(path.read_text()) if path.is_file() else {})
    real_save, real_append = off.save_state, off.append_router_event
    monkeypatch.setattr(off, "save_state", lambda st, path=state_f: real_save(st, path))
    monkeypatch.setattr(off, "append_router_event", lambda ev, path=events_f: real_append(ev, path))
    monkeypatch.setattr(off, "pick_route", lambda: {
        "target": "local", "provider": "ollama-fast", "port": 11435, "model": "ollama-fast/qwen3.5:4b",
        "model_name": "qwen3.5:4b", "base_url": "http://127.0.0.1:11435/v1"})

    assert off.main(["toggle", str(tmp_path), "--dry-run"]) == 0
    st = json.loads(state_f.read_text())
    assert st["enabled"] is True and st["model"] == "ollama-fast/qwen3.5:4b" and st["workdir"] == str(tmp_path)
    assert oct(state_f.stat().st_mode & 0o777) == "0o600"
    ev = json.loads(events_f.read_text().strip().splitlines()[-1])
    assert ev["status"] == "offline" and ev["target"] == "local" and ev["model"] == "ollama-fast/qwen3.5:4b"

    spec = importlib.util.spec_from_file_location("router_hud_overlay_offline_test", str(HUD_PATH))
    hud = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hud)
    info = hud.read_latest_route(events_f, tmp_path / "none.json", state_f)
    assert info["where"] == "OFFLINE" and info["text"] == "ollama-fast qwen3.5:4b" and info["color"] == "#e5484d"
    assert hud.offline_command("toggle")[-1] == "toggle"

    assert off.main(["toggle"]) == 0  # second toggle -> off
    assert json.loads(state_f.read_text())["enabled"] is False
    info = hud.read_latest_route(events_f, tmp_path / "none.json", state_f)
    assert info["target"] == "local" and info["where"] == ":11435"


def test_setup_installs_offline_mode_toggle() -> None:
    text = SETUP_SH_PATH.read_text(encoding="utf-8")
    assert 'OFFLINE_BIN="$HOME_DIR/.local/bin/agy-offline"' in text
    assert "Exec=$OFFLINE_BIN toggle" in text
    assert "offline_mode.py" in text
    rule = ROUTER_RULE_PATH.read_text(encoding="utf-8")
    assert "Offline Mode" in rule and "agy-offline" in rule


def test_offline_resolve_ui_prefers_desktop_then_web_then_tui(tmp_path: Path) -> None:
    off = _load_offline()
    desktop = tmp_path / "opencode-desktop"
    only_xdg = lambda n: "/usr/bin/xdg-open" if n == "xdg-open" else None  # noqa: E731
    assert off.resolve_ui("auto", which=only_xdg, desktop_bin=desktop) == "web"
    assert off.resolve_ui("auto", which=lambda n: None, desktop_bin=desktop) == "tui"
    desktop.write_text("#!/bin/sh\n")
    assert off.resolve_ui("auto", which=lambda n: None, desktop_bin=desktop) == "gui"
    assert off.resolve_ui("tui", which=lambda n: None, desktop_bin=desktop) == "tui"
    assert off.resolve_ui("web", which=lambda n: None, desktop_bin=desktop) == "web"


def test_offline_default_model_set_and_restore(tmp_path: Path) -> None:
    off = _load_offline()
    cfg = tmp_path / "opencode.json"
    cfg.write_text(json.dumps({"model": "colab-ollama/qwen3-coder:30b", "provider": {"x": {"a": 1}}}))
    changed, prev = off.set_default_model("ollama-fast/qwen3.5:4b", cfg)
    assert changed and prev == "colab-ollama/qwen3-coder:30b"
    data = json.loads(cfg.read_text())
    assert data["model"] == "ollama-fast/qwen3.5:4b" and data["provider"] == {"x": {"a": 1}}
    assert oct(cfg.stat().st_mode & 0o777) == "0o600"

    state = {"model": "ollama-fast/qwen3.5:4b", "prev_model": prev}
    assert off.restore_default_model(state, cfg) is True
    assert json.loads(cfg.read_text())["model"] == "colab-ollama/qwen3-coder:30b"

    # user picked another default meanwhile -> leave it alone
    off.set_default_model("ollama-fast/qwen3.5:4b", cfg)
    cfg.write_text(json.dumps({"model": "user/choice"}))
    assert off.restore_default_model(state, cfg) is False
    assert json.loads(cfg.read_text())["model"] == "user/choice"

    # invalid / missing config is never rewritten
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert off.set_default_model("m/x", bad) == (False, None) and bad.read_text() == "{not json"
    assert off.set_default_model("m/x", tmp_path / "missing.json") == (False, None)


def test_offline_gui_dry_run_plans_desktop_and_kickoff(tmp_path: Path, monkeypatch) -> None:
    off = _load_offline()
    state_f, events_f, cfg = tmp_path / "s.json", tmp_path / "e.jsonl", tmp_path / "opencode.json"
    cfg.write_text(json.dumps({"model": "colab-ollama/qwen3-coder:30b"}))
    real_save, real_append = off.save_state, off.append_router_event
    monkeypatch.setattr(off, "load_state", lambda path=state_f: json.loads(path.read_text()) if path.is_file() else {})
    monkeypatch.setattr(off, "save_state", lambda st, path=state_f: real_save(st, path))
    monkeypatch.setattr(off, "append_router_event", lambda ev, path=events_f: real_append(ev, path))
    monkeypatch.setattr(off, "OPENCODE_CONFIG_FILE", cfg)
    monkeypatch.setattr(off, "find_opencode", lambda: "/x/opencode")
    monkeypatch.setattr(off, "pick_route", lambda: {
        "target": "colab", "provider": "colab-ollama", "port": 11436, "gpu": "L4",
        "model": "colab-ollama/qwen3-coder:30b", "model_name": "qwen3-coder:30b",
        "base_url": "http://127.0.0.1:11436/v1"})

    import contextlib, io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        assert off.main(["on", str(tmp_path), "--ui", "gui", "--dry-run"]) == 0
    plan = json.loads(buf.getvalue())
    assert plan["ui"] == "gui"
    assert plan["kickoff"][:4] == ["/x/opencode", "run", "-m", "colab-ollama/qwen3-coder:30b"]
    assert plan["kickoff"][4:6] == ["--title", f"Offline Mode · {tmp_path.name}"]
    assert "AGENTS.md" in plan["kickoff"][-1]
    assert json.loads(state_f.read_text())["ui"] == "gui"
    # dry-run never edits the user's OpenCode config
    assert json.loads(cfg.read_text())["model"] == "colab-ollama/qwen3-coder:30b"


def test_setup_installs_opencode_desktop_gui() -> None:
    text = SETUP_SH_PATH.read_text(encoding="utf-8")
    assert "releases/latest/download/$OC_DESKTOP_ASSET" in text
    assert "--appimage-extract" in text
    assert 'OPENCODE_DESKTOP_BIN="$HOME_DIR/.local/bin/opencode-desktop"' in text
    assert "mesa-vulkan-drivers" in text
