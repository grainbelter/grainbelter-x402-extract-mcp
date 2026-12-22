#!/usr/bin/env python3
"""Zero-Token On-VPS 8:00 AM CST Daily Executive Briefing Emailer.

Runs directly on the Ubuntu VPS at `08:00:00 America/Chicago` via
`x402-morning-email.timer` (after 7:20 AM HorizonScout, 7:25 AM Market Intel,
and 7:40 AM GrowthStrategist) with zero Antigravity/Gemini token burn.

Supports two zero-cost delivery transports automatically from `/etc/x402-email.env`:
  1. Gmail / Standard SMTP (`smtp.gmail.com:465` SSL or `:587` STARTTLS)
     using a 16-character Google App Password (spaces stripped automatically).
  2. Resend HTTPS API (`https://api.resend.com/emails`) when secret starts with `re_`.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import smtplib
import ssl
import sys
from email.message import EmailMessage
from html import escape as _esc
from pathlib import Path
from typing import Any, Callable
from zoneinfo import ZoneInfo

import httpx
from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.swarm_status import collect_swarm_status
from swarm.growth_strategist import GrowthStrategist


def _fmt_usd(atomic: int) -> str:
    return f"${atomic / 1_000_000:,.6f}"


def detect_email_provider(secret: str, explicit_provider: str = "") -> str:
    prov = explicit_provider.strip().lower()
    if prov in ("resend", "smtp"):
        return prov
    if secret.strip().startswith("re_"):
        return "resend"
    return "smtp"


def build_morning_briefing_email(
    db_path: str | Path,
    *,
    public_base_url: str | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Assemble subject, plain-text body, and styled HTML body from live VPS SQLite WAL & JSON telemetry."""
    path = Path(db_path)
    pub_url = (public_base_url or os.getenv("PUBLIC_BASE_URL", "https://ai-agentz.com")).strip().rstrip("/")
    cst_now = (
        dt.datetime.fromtimestamp(now, tz=dt.timezone.utc).astimezone(ZoneInfo("America/Chicago"))
        if now is not None
        else dt.datetime.now(tz=ZoneInfo("America/Chicago"))
    )
    date_label = cst_now.strftime("%Y-%m-%d (%a %I:%M %p %Z)")

    snap = collect_swarm_status(path, public_base_url=pub_url)
    brief = GrowthStrategist(
        db_path=path,
        public_base_url=pub_url,
        use_llm_note=False,
    ).generate_brief(persist=False, now=now)
    brief_dict = brief.as_dict()

    rev24 = brief_dict.get("revenue_24h") or {}
    tp = snap.get("throughput") or {}
    tr = snap.get("treasury") or {}
    wd = snap.get("watchdog") or {}
    hz = brief_dict.get("horizon_scout_report") or snap.get("horizon_scout") or {}
    mk = brief_dict.get("market_intelligence_report") or {}
    triad = brief_dict.get("triad_improve_session") or {}

    gross_24h_atomic = int(rev24.get("gross_24h_atomic", tp.get("gross_usdc_24h_atomic", 0)))
    settled_24h = int(rev24.get("settled_calls_24h", tp.get("settled_calls_24h", 0)))
    failed_24h = int(rev24.get("failed_zero_debit_calls_24h", 0))
    self_seed_total = int(rev24.get("self_seed_calls_total", tp.get("self_seed_calls", 0)))
    self_seed_gross_total = int(rev24.get("self_seed_gross_total_atomic", tp.get("self_seed_gross_atomic", 0)))
    prev_24h_atomic = int(rev24.get("gross_prev_24h_atomic", 0))
    delta_pct = rev24.get("growth_24h_pct")
    if delta_pct is not None and (prev_24h_atomic > 0 or gross_24h_atomic > 0):
        delta_str = f"{float(delta_pct):+.1f}% vs prior 24h"
    else:
        delta_str = "launch baseline"

    wd_ok = bool(wd.get("healthy", True))
    wd_status = "HEALTHY" if wd_ok else "ACTION_NEEDED"
    hz_score = float(hz.get("horizon_readiness_score", 0.0)) if hz else 0.0
    mk_score = float(mk.get("competitive_position_score", 0.0)) if mk else 0.0

    subject = (
        f"[x402 Daily Briefing] {cst_now.strftime('%Y-%m-%d')} | "
        f"Organic 24h: {_fmt_usd(gross_24h_atomic)} ({settled_24h} calls) | "
        f"Watchdog: {wd_status} | Horizon: {hz_score:.0f}/100"
    )

    owner_unswept = int(tr.get("unswept_owner_treasury_atomic", 0))
    owner_swept = int(tr.get("confirmed_sweeps_atomic", 0))
    op_bal = int(tr.get("operating_reinvestment_atomic", 0))
    res_bal = int(tr.get("swarm_reserve_atomic", 0))
    ref_escrow = int(tr.get("referral_escrow_atomic", 0))

    eco = mk.get("ecosystem_pulse") or {}
    land = mk.get("base_mainnet_mcp_landscape") or {}
    http_land = mk.get("base_mainnet_http_landscape") or {}
    sol_land = mk.get("solana_mainnet_landscape") or {}
    indexed_mcp = int(land.get("our_indexed_tools_count", 0))
    target_cnt = int(land.get("our_target_tools_count", 16))
    indexed_http = int(http_land.get("our_indexed_http_count", 0))
    total_base_mcp = int(land.get("total_base_mainnet_mcp_entries", 0))
    total_base_http = int(http_land.get("total_base_mainnet_http_entries", 0))
    total_solana = int(sol_land.get("total_solana_entries", 0))
    eco_24h = int(eco.get("settlements_24h", 0))
    eco_up = eco.get("ecosystem_uptime_24h_pct")
    eco_up_str = f"{float(eco_up):.1f}%" if eco_up is not None else "n/a"

    m = brief_dict.get("metrics_snapshot") or brief_dict.get("metrics") or {}
    funnel_ch = m.get("funnel_challenges") or {}
    rest_ch = int(funnel_ch.get("rest_402_challenge", 0))
    mcp_ch = int(funnel_ch.get("mcp_402_challenge", 0))
    by_net = m.get("organic_settled_by_network") or {}
    net_parts = [
        f"{net}={int(v.get('settled_count', 0))} calls ({_fmt_usd(int(v.get('gross_atomic_usdc', 0)))})"
        for net, v in sorted(by_net.items())
    ]
    net_breakdown_str = ", ".join(net_parts) if net_parts else "none yet"

    hz_findings = list(hz.get("findings") or hz.get("top_findings") or [])[:4]
    mk_plays = list(mk.get("strategic_plays") or [])[:3]
    top_actions = list(brief_dict.get("top_actions") or [])[:4]
    raw_triad_score = (
        triad.get("composite_score")
        if triad.get("composite_score") is not None
        else (triad.get("round_2_score") if triad.get("round_2_score") is not None else triad.get("readiness_score"))
    )
    triad_score_str = f"{float(raw_triad_score):.1f}/100" if raw_triad_score is not None else "n/a"
    triad_verdict = str(triad.get("verdict") or "PENDING")

    bazaar_line = (
        f"{indexed_http}/{target_cnt} HTTP REST + {indexed_mcp}/{target_cnt} MCP tools indexed "
        f"({indexed_http + indexed_mcp}/{target_cnt * 2} total)"
        if http_land
        else f"{indexed_mcp}/{target_cnt} tools indexed (of {total_base_mcp} Base MCP entries)"
    )
    http_market_extra = (
        f" | Base HTTP catalog={total_base_http:,} (median ${float(http_land.get('median_price_usdc', 0.0)):.4f})"
        if total_base_http > 0
        else ""
    )
    sol_market_extra = (
        f" | Solana catalog={total_solana:,} (median ${float(sol_land.get('median_price_usdc', 0.0)):.4f})"
        if total_solana > 0
        else ""
    )

    # Plain-text version
    txt_lines = [
        f"x402-extract-mcp 8:00 AM CST Daily Executive Briefing ({pub_url})",
        f"Generated: {date_label} | Network: eip155:8453 (Base Mainnet)",
        "=" * 74,
        "",
        "A. PRIOR 24-HOUR ORGANIC REVENUE, 60/30/10 TREASURY & 24/7 WATCHDOG",
        f"  - Organic 24h Revenue   : {_fmt_usd(gross_24h_atomic)} ({settled_24h} third-party calls, {delta_str})",
        f"  - All-Time Organic      : {_fmt_usd(int(tp.get('gross_usdc_atomic', 0)))} ({int(tp.get('settled_calls', 0))} calls | {failed_24h} 24h zero-debit rejects)",
        f"  - Organic by Rail       : {net_breakdown_str}",
        f"  - 402 Quote Funnel      : rest_402_challenge={rest_ch} | mcp_402_challenge={mcp_ch}",
        f"  - Internal Self-Seeds   : {self_seed_total} indexing calls ({_fmt_usd(self_seed_gross_total)} circular, excluded from profit)",
        f"  - Your 10% Owner Sweep  : {_fmt_usd(owner_unswept)} unswept | {_fmt_usd(owner_swept)} swept to Rabby",
        f"  - AI Team (60% / 30%)   : {_fmt_usd(op_bal)} Operating | {_fmt_usd(res_bal)} Swarm Reserve",
        f"  - Partners (10% Escrow) : {_fmt_usd(ref_escrow)} referral escrow",
        f"  - 24/7 VPS Watchdog     : {wd_status} | restarts_24h={int(wd.get('auto_restarts_24h', 0))} | gas={wd.get('hot_wallet_eth', 'n/a')} ETH | disk={wd.get('disk_used_pct', 'n/a')}% | free_ram={wd.get('mem_available_mb', 'n/a')} MB",
        "",
        f"B. HORIZONSCOUT (3-4 STEPS AHEAD) — Readiness: {hz_score:.1f}/100",
    ]
    if hz.get("auto_fixes_applied"):
        txt_lines.append(f"  - Auto-Fixes Applied: {', '.join(str(x) for x in hz['auto_fixes_applied'])}")
    for f in hz_findings:
        txt_lines.append(
            f"  - [{f.get('severity', 'INFO')}] {f.get('title', '')} ({f.get('status', '')})\n"
            f"    Remedy: {f.get('preemptive_remedy', '')}"
        )

    txt_lines.extend(
        [
            "",
            f"C. MARKET & COMPETITIVE STRATEGY — Position: {mk_score:.1f}/100",
            f"  - PayAI Bazaar Indexed  : {bazaar_line}{http_market_extra}{sol_market_extra}",
            f"  - Ecosystem 24h Pulse   : {eco_24h:,} settlements | Base MCP entries={total_base_mcp} | competitor avg 24h uptime={eco_up_str}",
        ]
    )
    for p in mk_plays:
        txt_lines.append(f"  - [{p.get('priority', 'P0')}] {p.get('title', '')}: {p.get('strategic_move', '')}")

    txt_lines.extend(
        [
            "",
            f"D. TRIAD IMPROVE ({triad_score_str} {triad_verdict}) & TODAY'S TOP GROWTH ACTIONS",
        ]
    )
    for a in top_actions:
        txt_lines.append(f"  - [{a.get('priority', 'P1')}] {a.get('title', '')}: {a.get('recommended_action', '')}")
    txt_lines.append("")
    txt_lines.append(f"Live Operator Console: {pub_url}/dashboard")
    text_body = "\n".join(txt_lines) + "\n"

    # Styled HTML version
    hz_html = "".join(
        f"<li><strong>[{_esc(str(f.get('severity', 'INFO')))}] {_esc(str(f.get('title', '')))}</strong> "
        f"<em>({_esc(str(f.get('status', '')))})</em><br>"
        f"<span style='color:#475569'>Remedy: {_esc(str(f.get('preemptive_remedy', '')))}</span></li>"
        for f in hz_findings
    ) or "<li>All 4 lookahead horizons guarded green.</li>"

    mk_html = "".join(
        f"<li><strong>[{_esc(str(p.get('priority', 'P0')))}] {_esc(str(p.get('title', '')))}</strong><br>"
        f"<span style='color:#475569'>{_esc(str(p.get('strategic_move', '')))}</span></li>"
        for p in mk_plays
    ) or "<li>Market census scheduled at 7:25 AM CST.</li>"

    act_html = "".join(
        f"<li><strong>[{_esc(str(a.get('priority', 'P1')))}] {_esc(str(a.get('title', '')))}</strong><br>"
        f"<span style='color:#475569'>{_esc(str(a.get('recommended_action', '')))}</span></li>"
        for a in top_actions
    ) or "<li>No pending manual actions.</li>"

    badge_bg = "#16a34a" if wd_ok else "#dc2626"
    html_body = f"""<!doctype html>
<html><body style="font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f8fafc;color:#0f172a;margin:0;padding:20px">
  <div style="max-width:680px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:12px;overflow:hidden">
    <div style="background:#0f172a;color:#f8fafc;padding:20px 24px">
      <div style="font-size:12px;color:#38bdf8;text-transform:uppercase;letter-spacing:0.06em">Base Mainnet (eip155:8453) &bull; {_esc(pub_url)}</div>
      <h1 style="margin:6px 0 4px;font-size:20px">8:00 AM CST Daily Executive Briefing</h1>
      <div style="font-size:13px;color:#94a3b8">{_esc(date_label)} &bull; <span style="background:{badge_bg};color:#fff;padding:2px 8px;border-radius:999px;font-weight:600">{_esc(wd_status)}</span></div>
    </div>
    <div style="padding:20px 24px">
      <h2 style="font-size:15px;color:#0284c7;margin:0 0 10px;border-bottom:1px solid #e2e8f0;padding-bottom:6px">A. Prior 24-Hour Organic Revenue, 60/30/10 Treasury &amp; 24/7 Watchdog</h2>
      <table style="width:100%;border-collapse:collapse;font-size:13px;margin-bottom:16px">
        <tr><td style="padding:5px 0;color:#64748b">Organic 24h USDC Revenue</td><td style="padding:5px 0;font-weight:700">{_esc(_fmt_usd(gross_24h_atomic))} ({settled_24h} third-party calls &bull; {_esc(delta_str)})</td></tr>
        <tr><td style="padding:5px 0;color:#64748b">All-Time Organic USDC</td><td style="padding:5px 0">{_esc(_fmt_usd(int(tp.get('gross_usdc_atomic', 0))))} ({int(tp.get('settled_calls', 0))} calls &bull; {failed_24h} 24h zero-debit rejects)</td></tr>
        <tr><td style="padding:5px 0;color:#64748b">Internal Self-Seed Indexing</td><td style="padding:5px 0;color:#64748b">{self_seed_total} calls ({_esc(_fmt_usd(self_seed_gross_total))} circular &bull; excluded from profit)</td></tr>
        <tr><td style="padding:5px 0;color:#64748b">Your 10% Owner Sweep (Rabby)</td><td style="padding:5px 0"><strong>{_esc(_fmt_usd(owner_unswept))}</strong> unswept &bull; {_esc(_fmt_usd(owner_swept))} swept</td></tr>
        <tr><td style="padding:5px 0;color:#64748b">A.I. Team (60% Op / 30% R&amp;D)</td><td style="padding:5px 0">{_esc(_fmt_usd(op_bal))} Operating &bull; {_esc(_fmt_usd(res_bal))} Swarm Reserve</td></tr>
        <tr><td style="padding:5px 0;color:#64748b">Partners (10% Referral Escrow)</td><td style="padding:5px 0">{_esc(_fmt_usd(ref_escrow))}</td></tr>
        <tr><td style="padding:5px 0;color:#64748b">24/7 VPS Watchdog</td><td style="padding:5px 0">{int(wd.get('auto_restarts_24h', 0))} restarts &bull; Gas: {_esc(str(wd.get('hot_wallet_eth', 'n/a')))} ETH &bull; Disk: {_esc(str(wd.get('disk_used_pct', 'n/a')))}% &bull; Free RAM: {_esc(str(wd.get('mem_available_mb', 'n/a')))} MB</td></tr>
      </table>

      <h2 style="font-size:15px;color:#0284c7;margin:16px 0 8px;border-bottom:1px solid #e2e8f0;padding-bottom:6px">B. HorizonScout (3&ndash;4 Steps Ahead) &mdash; Readiness {hz_score:.1f}/100</h2>
      <ul style="font-size:13px;line-height:1.5;padding-left:18px;margin:0 0 16px">{hz_html}</ul>

      <h2 style="font-size:15px;color:#0284c7;margin:16px 0 8px;border-bottom:1px solid #e2e8f0;padding-bottom:6px">C. Market &amp; Competitive Strategy &mdash; Position {mk_score:.1f}/100</h2>
      <p style="font-size:13px;margin:0 0 8px;color:#334155"><strong>PayAI Bazaar Base Mainnet:</strong> {_esc(bazaar_line)}{_esc(http_market_extra)} &bull; <strong>24h Ecosystem:</strong> {eco_24h:,} settlements ({_esc(eco_up_str)} competitor avg uptime)</p>
      <ul style="font-size:13px;line-height:1.5;padding-left:18px;margin:0 0 16px">{mk_html}</ul>

      <h2 style="font-size:15px;color:#0284c7;margin:16px 0 8px;border-bottom:1px solid #e2e8f0;padding-bottom:6px">D. Triad Improve ({_esc(triad_score_str)} {_esc(triad_verdict)}) &amp; Priority Actions</h2>
      <ul style="font-size:13px;line-height:1.5;padding-left:18px;margin:0 0 16px">{act_html}</ul>

      <div style="font-size:12px;color:#64748b;border-top:1px solid #e2e8f0;padding-top:12px">
        Sent automatically from your InterServer VPS (0 AI tokens burned) &bull; <a href="{_esc(pub_url)}/dashboard" style="color:#0284c7">Open Live Operator Console</a>
      </div>
    </div>
  </div>
</body></html>"""

    return {
        "subject": subject,
        "text": text_body,
        "html": html_body,
        "summary": {
            "gross_24h_atomic": gross_24h_atomic,
            "settled_24h": settled_24h,
            "self_seed_calls_total": self_seed_total,
            "watchdog_healthy": wd_ok,
            "horizon_readiness_score": hz_score,
            "competitive_position_score": mk_score,
            "triad_score": raw_triad_score,
        },
    }


def dispatch_briefing_email(
    *,
    subject: str,
    text_body: str,
    html_body: str,
    to_addrs: list[str],
    secret: str,
    from_addr: str = "",
    provider: str = "",
    smtp_host: str = "smtp.gmail.com",
    smtp_port: int = 465,
    smtp_user: str = "",
    http_client: httpx.Client | None = None,
    smtp_sender: Callable[[EmailMessage, str, int, str, str], None] | None = None,
) -> dict[str, Any]:
    """Deliver the briefing email via Resend HTTPS API (`re_...`) or SMTP TLS (Gmail App Password)."""
    cleaned_to = [addr.strip() for addr in to_addrs if addr.strip()]
    if not cleaned_to:
        raise ValueError("BRIEFING_EMAIL_TO is required (at least one recipient email address).")
    if not secret.strip():
        raise ValueError("VPS_BRIEFING_EMAIL_SECRET is missing.")

    chosen = detect_email_provider(secret, provider)
    if chosen == "resend":
        sender = from_addr.strip() or "x402 Swarm Briefing <onboarding@resend.dev>"
        owns = http_client is None
        client = http_client or httpx.Client(timeout=15.0)
        try:
            resp = client.post(
                "https://api.resend.com/emails",
                headers={
                    "Authorization": f"Bearer {secret.strip()}",
                    "Content-Type": "application/json",
                },
                json={
                    "from": sender,
                    "to": cleaned_to,
                    "subject": subject,
                    "text": text_body,
                    "html": html_body,
                },
            )
            if resp.status_code >= 400:
                raise RuntimeError(f"Resend HTTP {resp.status_code}: {resp.text[:240]}")
            body = resp.json()
            return {"provider": "resend", "to": cleaned_to, "id": body.get("id")}
        finally:
            if owns:
                client.close()

    # SMTP transport (supports 16-char Google App Passwords with or without spaces)
    login_user = smtp_user.strip() or from_addr.strip() or cleaned_to[0]
    sender_hdr = from_addr.strip() or login_user
    normalized_pw = "".join(secret.split()) if "gmail.com" in smtp_host.lower() else secret.strip()

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender_hdr
    msg["To"] = ", ".join(cleaned_to)
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")

    if smtp_sender is not None:
        smtp_sender(msg, smtp_host, smtp_port, login_user, normalized_pw)
    else:
        ctx = ssl.create_default_context()
        if int(smtp_port) == 465:
            with smtplib.SMTP_SSL(smtp_host, int(smtp_port), timeout=20, context=ctx) as srv:
                srv.login(login_user, normalized_pw)
                srv.send_message(msg)
        else:
            with smtplib.SMTP(smtp_host, int(smtp_port), timeout=20) as srv:
                srv.ehlo()
                srv.starttls(context=ctx)
                srv.ehlo()
                srv.login(login_user, normalized_pw)
                srv.send_message(msg)

    return {"provider": "smtp", "host": smtp_host, "port": int(smtp_port), "to": cleaned_to}


def _cli(argv: list[str] | None = None) -> int:
    if "pytest" not in sys.modules and "PYTEST_CURRENT_TEST" not in os.environ:
        load_dotenv()
        email_env = os.getenv("EMAIL_ENV_FILE", "/etc/x402-email.env").strip()
        if not os.getenv("VPS_BRIEFING_EMAIL_SECRET") and email_env and Path(email_env).is_file():
            try:
                load_dotenv(email_env, override=False)
            except PermissionError:
                pass

    parser = argparse.ArgumentParser(
        description="Zero-token VPS 8:00 AM CST Daily Executive Briefing emailer"
    )
    parser.add_argument(
        "--db",
        default=os.getenv("LEDGER_DB_PATH", "finance/ledger.db"),
        help="Path to SQLite WAL ledger database",
    )
    parser.add_argument(
        "--to",
        default=os.getenv("BRIEFING_EMAIL_TO", ""),
        help="Comma-separated recipient email address(es)",
    )
    parser.add_argument(
        "--from-addr",
        default=os.getenv("BRIEFING_EMAIL_FROM", ""),
        help="Optional sender email address",
    )
    parser.add_argument(
        "--provider",
        default=os.getenv("BRIEFING_EMAIL_PROVIDER", ""),
        help="Optional explicit provider ('smtp' or 'resend'; auto-detected by default)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Render email subject & preview JSON without sending network email",
    )
    args = parser.parse_args(argv)

    built = build_morning_briefing_email(args.db)
    if args.dry_run:
        print(
            json.dumps(
                {
                    "dry_run": True,
                    "subject": built["subject"],
                    "summary": built["summary"],
                    "text_length": len(built["text"]),
                    "html_length": len(built["html"]),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0

    secret = (
        os.getenv("VPS_BRIEFING_EMAIL_SECRET")
        or os.getenv("RESEND_API_KEY")
        or os.getenv("BRIEFING_SMTP_PASSWORD")
        or ""
    )
    to_list = [x.strip() for x in str(args.to).split(",") if x.strip()]
    delivery = dispatch_briefing_email(
        subject=built["subject"],
        text_body=built["text"],
        html_body=built["html"],
        to_addrs=to_list,
        secret=secret,
        from_addr=args.from_addr,
        provider=args.provider,
        smtp_host=os.getenv("BRIEFING_SMTP_HOST", "smtp.gmail.com"),
        smtp_port=int(os.getenv("BRIEFING_SMTP_PORT", "465")),
        smtp_user=os.getenv("BRIEFING_SMTP_USER", ""),
    )
    print(
        json.dumps(
            {
                "sent": True,
                "subject": built["subject"],
                "delivery": delivery,
                "summary": built["summary"],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
