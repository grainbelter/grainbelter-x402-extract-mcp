#!/usr/bin/env python3
"""Always-on lower-right corner widget (just above taskbar date/time) for Model Router.

Displays only where the latest request was routed and which model is active
(e.g. `colab-ollama qwen3-coder:30b`, `ollama-fast qwen3.5:4b`, `Gemini 4 Neon`).

Designed for Ubuntu / Zorin OS (native GTK3, borderless, zero focus-steal,
taskbar-hidden, SIGHUP-safe) with automatic Tkinter fallback. System notification
popups display cleanly over top of it. Polls ~/.gemini/router_events.jsonl by
mtime (~0% idle CPU, 0 LLM tokens).

Offline Mode toggle (right-click menu or double-click): when Antigravity quota and
AI credits are exhausted, opens a Local/Colab OpenCode agent on the current project
via offline_mode.py (OpenCode Desktop GUI by default) and shows `OFFLINE <model>` in red.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any

EVENTS_FILE = Path.home() / ".gemini" / "router_events.jsonl"
STATE_FILE = Path.home() / ".gemini" / "colab_ollama_state.json"
PID_FILE = Path.home() / ".gemini" / "router_hud.pid"
COLAB_GPU_BIN = Path.home() / ".local" / "bin" / "colab-gpu"
OFFLINE_STATE_FILE = Path.home() / ".gemini" / "offline_mode.json"
OFFLINE_BIN = Path.home() / ".local" / "bin" / "agy-offline"
OFFLINE_SCRIPT = Path(__file__).resolve().with_name("offline_mode.py")

TARGET_COLORS = {
    "antigravity": "#6c8cff",
    "colab": "#f5a524",
    "local": "#22c58b",
    "idle": "#6c768c",
    "offline": "#e5484d",
}


def read_offline_state(offline_file: Path = OFFLINE_STATE_FILE) -> dict[str, Any]:
    """Return the Offline Mode state written by offline_mode.py ({} if absent/invalid)."""
    try:
        raw = json.loads(offline_file.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except Exception:
        return {}


def offline_command(action: str) -> list[str]:
    """argv for offline_mode.py on|off|toggle|launch (installed bin preferred)."""
    if action not in ("on", "off", "toggle", "launch"):
        raise ValueError(action)
    if OFFLINE_BIN.is_file():
        return [str(OFFLINE_BIN), action]
    return [sys.executable, str(OFFLINE_SCRIPT), action]


def run_offline(action: str) -> None:
    try:
        subprocess.Popen(
            offline_command(action),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError:
        pass


def read_latest_route(
    events_file: Path = EVENTS_FILE,
    state_file: Path = STATE_FILE,
    offline_file: Path = OFFLINE_STATE_FILE,
) -> dict[str, Any]:
    """Return a minimal dict describing the latest active route for the corner widget."""
    latest: dict[str, Any] | None = None
    if events_file.is_file():
        try:
            for line in reversed(events_file.read_text(encoding="utf-8").splitlines()):
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(ev, dict) and ev.get("status") != "stopped":
                    latest = ev
                    break
        except OSError:
            latest = None

    colab_gpu: str | None = None
    if state_file.is_file():
        try:
            raw = json.loads(state_file.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                sessions = raw.get("sessions") if isinstance(raw.get("sessions"), dict) else {"ollama-coder": raw}
                for sess in sessions.values():
                    if isinstance(sess, dict) and sess.get("gpu"):
                        colab_gpu = str(sess["gpu"]).upper()
                        break
        except Exception:
            pass

    offline = read_offline_state(offline_file)
    if offline.get("enabled"):
        return {
            "target": "offline",
            "where": "OFFLINE",
            "text": str(offline.get("model") or "local/colab").strip().replace("/", " "),
            "color": TARGET_COLORS["offline"],
            "colab_gpu": colab_gpu,
            "offline": True,
        }

    if not latest:
        return {
            "target": "idle",
            "where": "IDLE",
            "text": "waiting…",
            "color": TARGET_COLORS["idle"],
            "colab_gpu": colab_gpu,
        }

    target = str(latest.get("target") or "antigravity").lower()
    if target not in TARGET_COLORS or target == "offline":
        target = "antigravity"

    model = str(latest.get("model") or "unknown").strip().replace("/", " ")
    if target == "colab":
        gpu = latest.get("gpu") or colab_gpu
        where = f"L4" if str(gpu).upper() == "L4" else (str(gpu).upper() if gpu else "COLAB")
    elif target == "local":
        port = latest.get("port")
        where = f":{port}" if port else "LOCAL"
    else:
        where = "AGY"

    return {
        "target": target,
        "where": where,
        "text": model,
        "color": TARGET_COLORS[target],
        "colab_gpu": colab_gpu,
        "ts": latest.get("ts"),
    }


def _stop_existing() -> bool:
    if not PID_FILE.is_file():
        return False
    try:
        pid = int(PID_FILE.read_text(encoding="utf-8").strip())
        if pid != os.getpid():
            os.kill(pid, signal.SIGTERM)
        PID_FILE.unlink(missing_ok=True)
        return True
    except Exception:
        PID_FILE.unlink(missing_ok=True)
        return False


def _write_pid() -> None:
    PID_FILE.parent.mkdir(parents=True, exist_ok=True)
    PID_FILE.write_text(f"{os.getpid()}\n", encoding="utf-8")


def _run_gtk(margin_x: int, margin_y: int, keep_above: bool) -> int:
    import gi  # type: ignore[import-not-found]

    gi.require_version("Gtk", "3.0")
    gi.require_version("Gdk", "3.0")
    from gi.repository import Gdk, GLib, Gtk  # type: ignore[import-not-found]

    css = b"""
    window {
      background-color: rgba(18, 21, 30, 0.88);
      border-radius: 999px;
      border: 1px solid rgba(130, 145, 175, 0.34);
    }
    .hud-box {
      padding: 3px 8px;
    }
    .hud-model {
      color: #edf1fa;
      font-family: monospace;
      font-size: 10.5px;
      font-weight: 700;
    }
    .hud-where {
      font-family: sans-serif;
      font-size: 9px;
      font-weight: 800;
      letter-spacing: 0.4px;
    }
    """
    provider = Gtk.CssProvider()
    provider.load_from_data(css)
    Gtk.StyleContext.add_provider_for_screen(
        Gdk.Screen.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
    )

    win = Gtk.Window(type=Gtk.WindowType.TOPLEVEL)
    win.set_title("Model Router HUD")
    win.set_decorated(False)
    win.set_resizable(False)
    win.set_skip_taskbar_hint(True)
    win.set_skip_pager_hint(True)
    win.set_accept_focus(False)
    win.set_focus_on_map(False)
    # UTILITY window stays above normal app windows while allowing GNOME Shell
    # notification popups to render cleanly over top of it.
    win.set_type_hint(Gdk.WindowTypeHint.UTILITY)
    win.set_keep_above(keep_above)
    win.stick()

    screen = win.get_screen()
    visual = screen.get_rgba_visual()
    if visual is not None:
        win.set_visual(visual)
        win.set_app_paintable(True)

    ebox = Gtk.EventBox()
    box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=5)
    box.get_style_context().add_class("hud-box")

    dot_lbl = Gtk.Label()
    model_lbl = Gtk.Label(label="waiting…")
    model_lbl.get_style_context().add_class("hud-model")
    model_lbl.set_max_width_chars(30)
    model_lbl.set_ellipsize(3)  # PANGO_ELLIPSIZE_END

    where_lbl = Gtk.Label(label="IDLE")
    where_lbl.get_style_context().add_class("hud-where")

    box.pack_start(dot_lbl, False, False, 0)
    box.pack_start(model_lbl, True, True, 0)
    box.pack_end(where_lbl, False, False, 0)
    ebox.add(box)
    win.add(ebox)

    state_ctx: dict[str, Any] = {"sig": None, "above": keep_above, "pinned": True}

    def position_above_clock() -> None:
        if not state_ctx["pinned"]:
            return
        display = Gdk.Display.get_default()
        mon = display.get_primary_monitor() or display.get_monitor(0)
        # get_workarea() automatically excludes the bottom taskbar/date-time bar,
        # so margin_y=6 places the pill right above the lower-right date/time clock.
        geo = mon.get_workarea() if mon else Gdk.Rectangle()
        w, h = win.get_size()
        x = max(geo.x, geo.x + geo.width - w - margin_x)
        y = max(geo.y, geo.y + geo.height - h - margin_y)
        win.move(x, y)

    def refresh(force: bool = False) -> bool:
        try:
            mt = EVENTS_FILE.stat().st_mtime_ns if EVENTS_FILE.is_file() else 0
            st_mt = STATE_FILE.stat().st_mtime_ns if STATE_FILE.is_file() else 0
            off_mt = OFFLINE_STATE_FILE.stat().st_mtime_ns if OFFLINE_STATE_FILE.is_file() else 0
            sig = (mt, st_mt, off_mt)
        except OSError:
            sig = (0, 0, 0)
        if not force and sig == state_ctx["sig"]:
            return True
        state_ctx["sig"] = sig
        info = read_latest_route()
        color = info["color"]
        dot_lbl.set_markup(f'<span foreground="{color}">●</span>')
        model_lbl.set_text(info["text"])
        where_lbl.set_markup(f'<span foreground="{color}">{GLib.markup_escape_text(info["where"])}</span>')
        GLib.idle_add(position_above_clock)
        return True

    def on_enter(_w, _e):
        # Fade gently on hover so any in-app popup behind it stays readable
        win.set_opacity(0.30)
        return False

    def on_leave(_w, _e):
        win.set_opacity(1.0)
        return False

    def on_click(_w, event):
        if event.button == 1 and event.type == Gdk.EventType._2BUTTON_PRESS:
            # Double-click = Offline Mode toggle (Local/Colab when Antigravity quota is out)
            run_offline("toggle")
            state_ctx["pinned"] = True
            GLib.idle_add(position_above_clock)
            return True
        if event.button == 1:
            state_ctx["pinned"] = False
            win.begin_move_drag(event.button, int(event.x_root), int(event.y_root), event.time)
            return True
        if event.button == 3:
            menu = Gtk.Menu()

            offline_on = bool(read_offline_state().get("enabled"))
            mi_off = Gtk.CheckMenuItem(label="Offline Mode (Local/Colab)")
            mi_off.set_active(offline_on)
            mi_off.connect("toggled", lambda item: run_offline("on" if item.get_active() else "off"))
            menu.append(mi_off)
            if offline_on:
                mi_open = Gtk.MenuItem(label="Open Offline Workspace (OpenCode)")
                mi_open.connect("activate", lambda _m: run_offline("launch"))
                menu.append(mi_open)
            menu.append(Gtk.SeparatorMenuItem())

            mi_hide = Gtk.MenuItem(label="Hide for 15s")
            def _hide_temp(_m):
                win.hide()
                GLib.timeout_add_seconds(15, lambda: (win.show_all(), position_above_clock(), False)[2])
            mi_hide.connect("activate", _hide_temp)
            menu.append(mi_hide)

            mi_snap = Gtk.MenuItem(label="Snap Above Date/Time")
            def _snap(_m):
                state_ctx["pinned"] = True
                position_above_clock()
            mi_snap.connect("activate", _snap)
            menu.append(mi_snap)

            mi_top = Gtk.CheckMenuItem(label="Always On Top")
            mi_top.set_active(state_ctx["above"])
            def _toggle_top(item):
                state_ctx["above"] = item.get_active()
                win.set_keep_above(state_ctx["above"])
            mi_top.connect("toggled", _toggle_top)
            menu.append(mi_top)

            if COLAB_GPU_BIN.is_file():
                mi_stop = Gtk.MenuItem(label="Stop Colab VM")
                mi_stop.connect(
                    "activate",
                    lambda _m: subprocess.Popen(
                        [str(COLAB_GPU_BIN), "stop"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    ),
                )
                menu.append(mi_stop)

            menu.append(Gtk.SeparatorMenuItem())
            mi_quit = Gtk.MenuItem(label="Quit Widget")
            mi_quit.connect("activate", lambda _m: Gtk.main_quit())
            menu.append(mi_quit)

            menu.show_all()
            menu.popup_at_pointer(event)
            return True
        return False

    ebox.add_events(
        Gdk.EventMask.ENTER_NOTIFY_MASK
        | Gdk.EventMask.LEAVE_NOTIFY_MASK
        | Gdk.EventMask.BUTTON_PRESS_MASK
    )
    ebox.connect("enter-notify-event", on_enter)
    ebox.connect("leave-notify-event", on_leave)
    ebox.connect("button-press-event", on_click)
    win.connect("destroy", Gtk.main_quit)
    screen.connect("size-changed", lambda *_a: GLib.idle_add(position_above_clock))

    _write_pid()
    win.show_all()
    refresh(force=True)
    GLib.timeout_add(1000, refresh)
    try:
        Gtk.main()
    finally:
        PID_FILE.unlink(missing_ok=True)
    return 0


def _run_tk(margin_x: int, margin_y: int, keep_above: bool) -> int:
    import tkinter as tk

    root = tk.Tk()
    root.overrideredirect(True)
    root.attributes("-topmost", keep_above)
    root.configure(bg="#12151e")

    frame = tk.Frame(root, bg="#12151e", highlightbackground="#394156", highlightthickness=1, padx=7, pady=2)
    frame.pack()

    dot = tk.Label(frame, text="●", bg="#12151e", fg="#6c768c", font=("Sans", 9, "bold"))
    dot.pack(side="left", padx=(0, 4))
    model_lbl = tk.Label(frame, text="waiting…", bg="#12151e", fg="#edf1fa", font=("Monospace", 8, "bold"))
    model_lbl.pack(side="left")
    where_lbl = tk.Label(frame, text="IDLE", bg="#12151e", fg="#6c768c", font=("Sans", 8, "bold"))
    where_lbl.pack(side="left", padx=(5, 0))

    # Reserve ~48px for bottom taskbar/date-time when Tk lacks workarea query
    tk_bottom_offset = margin_y + 48

    def place():
        root.update_idletasks()
        w = root.winfo_reqwidth()
        h = root.winfo_reqheight()
        sw = root.winfo_screenwidth()
        sh = root.winfo_screenheight()
        root.geometry(f"+{max(0, sw - w - margin_x)}+{max(0, sh - h - tk_bottom_offset)}")

    def poll():
        info = read_latest_route()
        dot.configure(fg=info["color"])
        model_lbl.configure(text=info["text"][:30])
        where_lbl.configure(text=info["where"], fg=info["color"])
        place()
        root.after(1000, poll)

    root.bind("<Button-3>", lambda _e: root.destroy())
    root.bind("<Double-Button-1>", lambda _e: run_offline("toggle"))
    _write_pid()
    poll()
    try:
        root.mainloop()
    finally:
        PID_FILE.unlink(missing_ok=True)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Always-on lower-right Model Router widget (above date/time).")
    parser.add_argument("--once", action="store_true", help="Print latest route JSON and exit.")
    parser.add_argument("--stop", action="store_true", help="Stop any running widget and exit.")
    parser.add_argument("--margin-x", type=int, default=8, help="Pixels from right edge (default: 8).")
    parser.add_argument("--margin-y", type=int, default=6, help="Pixels above taskbar/date-time (default: 6).")
    parser.add_argument("--no-above", action="store_true", help="Do not float above normal windows.")
    args = parser.parse_args(argv)

    if args.once:
        print(json.dumps(read_latest_route(), indent=2))
        return 0
    if args.stop:
        stopped = _stop_existing()
        print("Stopped Model Router widget." if stopped else "Model Router widget was not running.")
        return 0

    # Survive terminal exit when launched in background
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, signal.SIG_IGN)

    _stop_existing()
    keep_above = not args.no_above
    try:
        return _run_gtk(args.margin_x, args.margin_y, keep_above)
    except Exception:
        return _run_tk(args.margin_x, args.margin_y, keep_above)


if __name__ == "__main__":
    raise SystemExit(main())
