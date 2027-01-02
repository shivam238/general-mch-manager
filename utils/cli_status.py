"""Status display and multi-server profile management commands."""
from __future__ import annotations

import concurrent.futures
import platform
import sys
import time
from pathlib import Path
from typing import Any


def _cli():
    mod = sys.modules.get("mc_cli")
    if mod is None:
        import mc_cli as mod  # pragma: no cover
    return mod


def _get_playit_live_status(cfg: dict[str, Any]) -> tuple[bool, str]:
    c = _cli()
    saved = str((cfg.get("providers") or {}).get("playit_address") or "").strip()
    if c.has_systemd_playit():
        active = c._systemd_playit_active()
        addr = c._query_systemd_playit_address(saved) if active else saved
        return active, addr
    if c._agent_alive(cfg):
        code, st = c._local_get(cfg, "/v1/local/status", timeout=2.0)
        if code == 200 and isinstance(st, dict):
            ps = st.get("providers") or {}
            return bool(ps.get("playit_running")), str(ps.get("playit_address") or saved).strip()
    return False, saved


def _collect_status_probes(
    cfg: dict[str, Any],
    *,
    want_providers: bool,
    want_cloud: bool,
    want_peers: bool,
) -> tuple[
    dict[str, Any] | None,
    tuple[bool | None, str | None],
    tuple[bool, str, dict[str, Any]] | None,
    list[tuple[str, bool, str, dict[str, Any]]],
]:
    c = _cli()
    ts: dict[str, Any] | None = None
    pl_pair: tuple[bool | None, str | None] = (None, None)
    cstate: tuple[bool, str, dict[str, Any]] | None = None
    peer_rows: list[tuple[str, bool, str, dict[str, Any]]] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        fut_ts = pool.submit(c.collect_tailscale_info) if want_providers else None
        fut_pl = pool.submit(_get_playit_live_status, cfg) if want_providers else None
        fut_cloud = pool.submit(c.fetch_cloud_state, cfg) if want_cloud else None
        fut_peers = pool.submit(lambda: c.query_peers_parallel(cfg, timeout=(0.8, 1.8))) if want_peers else None
        if fut_ts is not None:
            ts = fut_ts.result()
        if fut_pl is not None:
            pl_pair = fut_pl.result()
        if fut_cloud is not None:
            cstate = fut_cloud.result()
        if fut_peers is not None:
            peer_rows = fut_peers.result()
    return ts, pl_pair, cstate, peer_rows


def cmd_status(cfg: dict[str, Any], *, brief: bool = False, watch: bool = False, _from_watch: bool = False) -> int:
    c = _cli()
    if watch and not brief and c.ui_is_live():
        try:
            while True:
                sys.stdout.write("\x1b[2J\x1b[H")
                rc_w = cmd_status(cfg, brief=False, watch=False, _from_watch=True)
                print("  [Live status — press Ctrl+C to return]")
                sys.stdout.flush()
                own_w = c.load_ownership(cfg)
                if str(own_w.get("mc_state") or "") != "paused":
                    return rc_w
                time.sleep(1.0)
        except KeyboardInterrupt:
            print()
            return 0

    own = c.load_ownership(cfg)
    rt = c.inspect_minecraft_runtime(
        cfg["server_dir"],
        server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
        tmux_session=cfg.get("tmux_session", "mc-cardboard"),
        mc_port=int(cfg.get("mc_port", 25565)),
        vc_port=int(cfg.get("voicechat_port", 24454)),
    )

    if brief:
        if not cfg.get("enabled"):
            return 0
        print()
        print("MULTI-HOST CLUSTER")
        print(f"  This Node:           {cfg['node_name']} ({cfg['node_id']})")
        print(f"  Active Owner:        {own.get('owner_name')} ({own.get('owner_id')}, epoch {own.get('epoch')})")
        print(f"  Transfer State:      {own.get('transfer_state')}")
        if c.cloud_configured(cfg):
            ok_cs, msg_cs, cstate = c.fetch_cloud_state(cfg)
            if ok_cs:
                print(f"  Cloud Lock (CF DO):  owner={cstate.get('owner_id') or '-'}, mc={cstate.get('mc_state')}, sync={cstate.get('sync_state')}, epoch={cstate.get('epoch')}")
                pstart = cstate.get("pending_start")
                if isinstance(pstart, dict) and pstart.get("node_id"):
                    print(f"  Cloud Lease:         {pstart.get('node_name') or pstart.get('node_id')} ({pstart.get('detail') or pstart.get('phase')})")
            else:
                print(f"  Cloud Lock (CF DO):  UNREACHABLE ({msg_cs})")
        for pid, ok_p, msg_p, pdata in c.query_peers_parallel(cfg, timeout=(1.5, 4.0)):
            if ok_p:
                pr = pdata.get("runtime") if isinstance(pdata.get("runtime"), dict) else {}
                po = pdata.get("ownership") if isinstance(pdata.get("ownership"), dict) else {}
                op = pdata.get("active_operation") if isinstance(pdata.get("active_operation"), dict) else {}
                op_s = str(op.get("state") or "idle").lower()
                extra_op = f", op={op_s}:{op.get('detail') or op_s} ({c._format_op_elapsed(op.get('elapsed_s'))})" if op_s not in ("", "idle") else ""
                print(f"  Peer ({pid}):   ONLINE (mc_running={pr.get('running')}, owner={po.get('owner_id')}, epoch={po.get('epoch')}{extra_op})")
            else:
                print(f"  Peer ({pid}):   UNREACHABLE ({msg_p})")
        return 0

    want_providers = (platform.system() == "Windows" or bool(cfg.get("portable_cli")))
    want_cloud = bool(cfg.get("enabled") and c.cloud_configured(cfg))
    want_peers = bool(cfg.get("enabled"))

    if c.ui_is_live():
        if _from_watch:
            ts, (pl_running, pl_addr), cstate, peer_rows = _collect_status_probes(
                cfg,
                want_providers=want_providers,
                want_cloud=want_cloud,
                want_peers=want_peers,
            )
        else:
            (ts, (pl_running, pl_addr), cstate, peer_rows), _ = c.run_with_live_box(
                "MCSERVER STATUS",
                lambda: _collect_status_probes(
                    cfg,
                    want_providers=want_providers,
                    want_cloud=want_cloud,
                    want_peers=want_peers,
                ),
                lambda _el, tick: [
                    c.format_status_row("spin", "Status", "Checking local server, Cloud & peers...", tick=tick),
                ],
            )
        c.print_status_box(cfg, own, rt, ts, cstate, peer_rows, playit_running=pl_running, playit_address=pl_addr)
        return 0

    print("========== MCSERVER STATUS ==========")
    print(f"Host:                  {cfg['node_name']} ({cfg['node_id']}, {cfg['os']})")
    print(f"Server Directory:      {cfg['server_dir']}")
    if rt["running"]:
        mc_status_str = "Running"
    elif str(own.get("mc_state") or "") == "paused":
        mc_status_str = c.format_pause_summary(own)
    else:
        mc_status_str = "Stopped"
    print(f"Minecraft Server:      {mc_status_str}")
    print(f"Cluster Mode:          {'Enabled' if cfg.get('enabled') else 'Standalone'}")
    print(f"Active Owner:          {own.get('owner_name')} ({own.get('owner_id')}, epoch {own.get('epoch')})")
    print(f"Transfer State:        {own.get('transfer_state')}")
    print(f"Last Backup:           {own.get('last_backup_file') or 'None recorded'}")
    ts, (pl_running, pl_addr), cstate, peer_rows = _collect_status_probes(
        cfg,
        want_providers=want_providers,
        want_cloud=want_cloud,
        want_peers=want_peers,
    )
    active_host = c.resolve_active_host_info(
        cfg, own, rt, ts, cstate, peer_rows,
        playit_running=pl_running, playit_address=pl_addr,
    )

    if active_host is not None:
        print()
        print("LIVE SERVER (JOIN HERE)")
        print(f"  Hosting Now:         {active_host['label']}")
        h_addrs = active_host.get("addresses") or {}
        h_provs = set(active_host.get("active_providers") or [])
        if h_addrs.get("playit"):
            print(f"  Join (Playit.gg):    {h_addrs['playit']}")
            if h_addrs.get("playit_ip") and h_addrs["playit_ip"] != h_addrs["playit"]:
                print(f"  Playit Direct IP:    {h_addrs['playit_ip']}")
        elif "playit" not in h_provs and not active_host["is_self"] and active_host.get("reachable"):
            print("  Join (Playit.gg):    Not active on host (Tailscale only)")
        if h_addrs.get("tailscale"):
            print(f"  Join (Tailscale):    {h_addrs['tailscale']}")
        if h_addrs.get("voicechat_tailscale"):
            print(f"  Voice Chat (TS):     {h_addrs['voicechat_tailscale']}")
        if h_addrs.get("duckdns"):
            print(f"  Join (Domain/DDNS):  {h_addrs['duckdns']}")
        if h_addrs.get("azure"):
            print(f"  Join (Azure):        {h_addrs['azure']}")
        if active_host["is_self"] and h_addrs.get("lan"):
            print(f"  Local / LAN:         {h_addrs.get('local') or ('localhost:' + str(cfg['mc_port']))}  |  {h_addrs['lan']}")

    print()
    print("LOCAL PORTS (THIS PC)")
    print(f"  Java TCP {cfg['mc_port']}:      {'listening' if rt['tcp_port_open'] else 'not listening'}")
    print(f"  VoiceChat UDP {cfg['voicechat_port']}: {'listening' if rt['udp_voicechat_open'] else 'not listening'}")
    if cfg.get("wake_on_join"):
        from utils.wake_proxy import wake_proxy_is_holding_port
        wk_live = wake_proxy_is_holding_port(int(cfg.get("mc_port") or 25565))
        print(f"  Wake-on-Join:        enabled (127.0.0.1:{cfg['mc_port']}, {'listening' if wk_live else 'idle'})")
    idle_en = bool(cfg.get("idle_shutdown_enabled", True))
    idle_m = int(cfg.get("idle_shutdown_minutes") or 5)
    print(f"  Idle Auto-Off:       {f'{idle_m} min (0 players -> off)' if idle_en else 'disabled'}")

    if ts is not None:
        pl_lbl = (f"Running ({pl_addr})" if pl_addr else "Running") if pl_running else (f"Stopped ({pl_addr})" if pl_addr else "Stopped")
        ts_lbl_p = (
            (f"Connected ({ts['ipv4']}, offline)" if ts.get("online") is False else f"Connected ({ts['ipv4']})")
            if ts["connected"]
            else str(ts["backend_state"])
        )
        print()
        print(f"THIS PC PROVIDERS ({platform.system()})")
        print(f"  Local Tailscale:     {ts_lbl_p}")
        print(f"  Local Playit.gg:     {pl_lbl}")

    if cfg.get("enabled"):
        if cstate is not None:
            ok_cs, msg_cs, cs = cstate
            print()
            print("CLOUD COORDINATOR (Always-On)")
            if ok_cs:
                print(f"  Cloud Owner:         {cs.get('owner_name') or cs.get('owner_id') or '-'} (epoch {cs.get('epoch')})")
                print(f"  Cloud MC State:      {cs.get('mc_state')} | Sync State: {cs.get('sync_state')}")
                auth_lbl = "Presigned (Worker-issued, <=300s)" if c.is_presign_mode(cfg) else "Legacy (shared keys on hosts)"
                print(f"  Cloud Auth Mode:     {auth_lbl}")
                pstart = cs.get("pending_start")
                if isinstance(pstart, dict) and pstart.get("node_id"):
                    print(f"  Cloud Lease:         {pstart.get('node_name') or pstart.get('node_id')} ({pstart.get('detail') or pstart.get('phase')})")
            else:
                print(f"  Cloud Status:        UNREACHABLE ({msg_cs})")
            if str(own.get("last_cloud_sync_error") or "").strip():
                print(f"  Cloud Warning:       LAST SYNC FAILED ({own.get('last_cloud_sync_error')}) — run 'mcserver sync-push'")
        elif str(own.get("last_cloud_sync_error") or "").strip():
            print()
            print(f"CLOUD WARNING:         LAST SYNC FAILED ({own.get('last_cloud_sync_error')}) — run 'mcserver sync-push'")
        print()
        print("PEERS")
        for pid, ok_p, msg_p, pdata in peer_rows:
            if ok_p:
                pr = pdata.get("runtime") if isinstance(pdata.get("runtime"), dict) else {}
                po = pdata.get("ownership") if isinstance(pdata.get("ownership"), dict) else {}
                op = pdata.get("active_operation") if isinstance(pdata.get("active_operation"), dict) else {}
                op_s = str(op.get("state") or "idle").lower()
                if op_s not in ("", "idle") and not pr.get("running"):
                    op_lbl = f"SYNCING/STARTING ({op.get('detail') or op_s}, {c._format_op_elapsed(op.get('elapsed_s'))})"
                    print(f"  {pid}: {op_lbl} | owner={po.get('owner_id')} @ epoch {po.get('epoch')}")
                else:
                    mc_lbl = "running" if pr.get("running") else ("paused" if po.get("mc_state") == "paused" else "stopped")
                    print(f"  {pid}: ONLINE | MC={mc_lbl} | owner={po.get('owner_id')} @ epoch {po.get('epoch')}")
                addrs = po.get("joining_addresses") or {}
                if addrs:
                    print(f"    Active addresses: {addrs}")
            else:
                print(f"  {pid}: UNREACHABLE ({msg_p})")
    return 0


def _profile_running(p_cfg: dict[str, Any]) -> bool:
    rt = _cli().inspect_minecraft_runtime(
        str(p_cfg.get("server_dir") or ""),
        server_jar=str(p_cfg.get("server_jar") or "fabric-server-launch.jar"),
        tmux_session=str(p_cfg.get("tmux_session") or ""),
        mc_port=int(p_cfg.get("mc_port") or 25565),
    )
    return bool(rt.get("running"))


def cmd_servers() -> int:
    c = _cli()
    profs = c.list_server_profiles()
    if not profs:
        print("No server profiles configured yet. Run 'mcserver setup' (or 'mcserver pair-join \"<token>\"').")
        return 0

    rows: list[tuple[bool, str, str, str, bool, int, int, str]] = []
    for item in profs:
        pcfg = item.get("config") or {}
        pown = item.get("ownership") or {}
        ag_port = int(pcfg.get("agent_port") or 7842)
        mc_port = int(pcfg.get("mc_port") or 25565)
        running = _profile_running(pcfg) if pcfg.get("server_dir") else False
        mc_state = "Running" if running else ("Paused" if str(pown.get("mc_state") or "") == "paused" else "Stopped")
        st_dir = item.get("state_dir")
        up = _agent_alive_dir(pcfg, Path(st_dir)) if st_dir else c._ping_agent(ag_port)[0]
        rows.append((
            bool(item.get("active")),
            str(item["profile"]),
            str(pcfg.get("cluster_id") or "-"),
            mc_state,
            up,
            mc_port,
            ag_port,
            str(pcfg.get("server_dir") or ""),
        ))

    if not c.ui_is_live():
        print("========== SERVER PROFILES ==========")
        for active, slug, cid, mc_s, ag_up, mc_p, ag_p, sdir in rows:
            mark = "*" if active else " "
            ag_s = f"up:{ag_p}" if ag_up else f"off:{ag_p}"
            print(f"  {mark} {slug:<20} cluster={cid:<18} mc={mc_s:<8} agent={ag_s:<10} port={mc_p} dir={sdir}")
        return 0

    box_rows: list[str] = []
    for active, slug, cid, mc_s, ag_up, mc_p, ag_p, sdir in rows:
        mark = f"{c.GREEN}*{c.RESET}" if active else f"{c.DIM} {c.RESET}"
        if mc_s == "Running":
            mc_col = f"{c.GREEN}Running{c.RESET}"
        elif mc_s == "Paused":
            mc_col = f"{c.YELLOW}Paused{c.RESET}"
        else:
            mc_col = f"{c.DIM}Stopped{c.RESET}"
        ag_col = f"{c.GREEN}:{ag_p}{c.RESET}" if ag_up else f"{c.DIM}off:{ag_p}{c.RESET}"
        box_rows.append(
            f"  {mark} {c.CYAN if active else c.BOLD}{slug:<18}{c.RESET}  cluster={cid:<16}  MC={mc_col}  Agent={ag_col}  TCP:{mc_p}"
        )
        box_rows.append(f"      {c.DIM}{sdir}{c.RESET}")
    print()
    for ln in c.box_lines("MCSERVER PROFILES", box_rows, width=96):
        print(ln)
    print()
    return 0


def cmd_use(rest: list[str]) -> int:
    c = _cli()
    if len(rest) > 1:
        print("[FAIL] Usage: mcserver use <profile>", file=sys.stderr)
        return 2
    profs = c.list_server_profiles()
    if not profs:
        print("[FAIL] No server profiles configured yet. Run 'mcserver setup' first.", file=sys.stderr)
        return 1
    target = rest[0].strip() if rest else ""
    if not target:
        if not c.sys.stdin.isatty():
            print("Usage: mcserver use <profile>", file=sys.stderr)
            return 2
        print("\nAvailable server profiles:")
        for idx, item in enumerate(profs, 1):
            mark = "*" if item.get("active") else " "
            pcfg = item.get("config") or {}
            print(f"  [{idx}] {mark} {item['profile']} ({pcfg.get('server_dir')})")
        pick = input("Choose profile number or name: ").strip()
        if not pick:
            return 0
        if pick.isdigit() and 1 <= int(pick) <= len(profs):
            target = profs[int(pick) - 1]["profile"]
        else:
            target = pick
    ok, msg, new_cfg = c.select_server_profile(target)
    if not ok:
        print(f"[FAIL] {msg}", file=sys.stderr)
        return 1
    print(f"[ OK ] {msg} ({new_cfg['server_dir']}, agent port {new_cfg['agent_port']})")
    return 0


def _agent_alive_dir(cfg: dict[str, Any], state_dir: Path) -> bool:
    c = _cli()
    port = int(cfg.get("agent_port") or 7842)
    up, data = c._ping_agent(port)
    if not up:
        return False
    pdir = str(data.get("state_dir") or "").strip()
    if pdir:
        try:
            return Path(pdir).resolve() == state_dir.resolve()
        except OSError:
            pass
    return False


def cmd_server_remove(rest: list[str]) -> int:
    c = _cli()
    if len(rest) != 1 or not rest[0].strip():
        print("[FAIL] Usage: mcserver server-remove <profile>", file=sys.stderr)
        return 2
    target = rest[0].strip()
    hit = c.find_profile(target)
    if hit and hit.get("state_dir"):
        hcfg = hit.get("config") or {}
        if hcfg and _profile_running(hcfg):
            print(f"[FAIL] Minecraft is currently running on profile '{hit['profile']}'. Stop it first ('mcserver --server {hit['profile']} off').", file=sys.stderr)
            return 1
        hdir = Path(hit["state_dir"])
        if hcfg and _agent_alive_dir(hcfg, hdir):
            try:
                hit_token = c.get_or_create_local_token(hdir)
                code_sd, data_sd = c._local_post(hcfg, "/v1/local/agent-shutdown", {}, timeout=3.0, token=hit_token)
                if code_sd == 200 and data_sd.get("ok"):
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline and _agent_alive_dir(hcfg, hdir):
                        time.sleep(0.1)
            except Exception:
                pass
    ok, msg = c.remove_server_profile(target, running_check_fn=_profile_running)
    print(f"[{' OK ' if ok else 'FAIL'}] {msg}", file=(sys.stdout if ok else sys.stderr))
    return 0 if ok else 1
