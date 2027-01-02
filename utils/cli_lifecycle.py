"""Native server start/stop/restart, backup/restore, and console command handlers."""
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any


def _cli():
    mod = sys.modules.get("mc_cli")
    if mod is None:
        import mc_cli as mod  # pragma: no cover
    return mod


def _is_windows() -> bool:
    return _cli().os.name == "nt"


def _normalize_providers(args_list: list[str]) -> list[str]:
    if not args_list:
        return []
    out: list[str] = []
    for raw in args_list:
        tok = raw.strip().lower()
        if tok in ("playit", "playit.gg"):
            if "playit" not in out:
                out.append("playit")
        elif tok == "tailscale":
            if "tailscale" not in out:
                out.append("tailscale")
        elif tok in ("azure", "relay"):
            if "azure" not in out:
                out.append("azure")
        elif tok == "full":
            for p in ("playit", "tailscale", "azure"):
                if p not in out:
                    out.append(p)
        else:
            raise ValueError(f"Unknown provider '{raw}'. Valid: playit, tailscale, azure, full")
    return out


def _prompt_providers(default_providers: tuple[str, ...] | None = None) -> list[str] | None:
    if _cli().ui_is_live():
        if default_providers is not None:
            return _cli().prompt_providers_tui(default_providers=default_providers)
        return _cli().prompt_providers_tui()
    print("\nSelect crossplay providers:")
    print("  [1] Playit.gg + Tailscale (Recommended default)")
    print("  [2] Playit.gg only")
    print("  [3] Tailscale only (Private friends + UDP Voice Chat)")
    print("  [4] Azure / SSH Relay (requires local relay_ssh config)")
    print("  [5] Full (playit, tailscale, azure)")
    print("  Or type names comma-separated (e.g. playit,tailscale)")
    def_label = ",".join(default_providers) if default_providers else "1 / playit,tailscale"
    try:
        raw = input(f"Providers [{def_label}]: ").strip()
    except EOFError:
        return None
    if not raw:
        return list(default_providers) if default_providers else ["playit", "tailscale"]
    mapping = {
        "1": ["playit", "tailscale"],
        "2": ["playit"],
        "3": ["tailscale"],
        "4": ["azure"],
        "5": ["playit", "tailscale", "azure"],
    }
    if raw in mapping:
        return list(mapping[raw])
    toks = [t.strip() for t in raw.replace(" ", ",").split(",") if t.strip()]
    try:
        return _normalize_providers(toks)
    except ValueError as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return None


def _prompt_mode_and_providers() -> tuple[str, list[str]] | None:
    c = _cli()
    if c.ui_is_live():
        default_mode = "local"
        while True:
            mode = c.prompt_mode_tui() if default_mode == "local" else c.prompt_mode_tui(default_mode=default_mode)
            if mode is None:
                return None
            default_mode = mode
            if mode == "local":
                return "local", []
            provs = c.prompt_providers_tui()
            if provs is not None:
                return "crossplay", provs
            # Esc/Left/Backspace from Crossplay returns 1 step back to Hosting Mode (keeping Crossplay highlighted for → redo).
    print("\nSelect hosting mode:")
    print("  [1] Local (LAN / localhost)")
    print("  [2] Crossplay (Public / Tailscale / Playit)")
    try:
        choice = input("Choose [1/2] (default 1): ").strip() or "1"
    except EOFError:
        return None
    if choice == "1":
        return "local", []
    provs = _prompt_providers()
    if provs is None:
        return None
    return "crossplay", provs


def _print_addresses(cfg: dict[str, Any], providers: list[str], prov_res: dict[str, Any]) -> None:
    c = _cli()
    mc_port = int(cfg.get("mc_port") or 25565)
    vc_port = 0 if str(cfg.get("voicechat_port")) == "0" else int(cfg.get("voicechat_port") or 24454)
    lan = c.get_lan_ipv4()
    addrs = (prov_res or {}).get("addresses") or {}
    print("\n========== JOINING ADDRESSES ==========")
    print(f"  Local (This PC):   localhost:{mc_port}")
    if lan and lan != "127.0.0.1":
        print(f"  Local LAN:         {lan}:{mc_port}")
    if "playit" in providers:
        playit_ok = bool(((prov_res or {}).get("results") or {}).get("playit", {}).get("ok"))
        pl_disp = (addrs.get("playit") or "Running (check Playit dashboard)") if playit_ok else "Not running (start failed)"
        print(f"  Playit.gg:         {pl_disp}")
        if playit_ok and addrs.get("playit_ip") and addrs["playit_ip"] != pl_disp:
            print(f"  Playit Direct IP:  {addrs['playit_ip']}")
    if "tailscale" in providers:
        ts = c.collect_tailscale_info()
        if ts.get("ipv4"):
            print(f"  Tailscale:         {ts['ipv4']}:{mc_port}")
            if vc_port > 0:
                print(f"  Voice Chat (TS):   {ts['ipv4']}:{vc_port} (UDP)")
    if addrs.get("duckdns"):
        print(f"  Domain (DDNS):     {addrs['duckdns']}")
    if "azure" in providers and addrs.get("azure"):
        print(f"  Relay/Azure:       {addrs['azure']}")
    print()


def _rollback_failed_cloud_start(cfg: dict[str, Any], *, target_mc_state: str = "stopped") -> None:
    """Restore pre-start Cloud & local lock state if local Minecraft failed immediately to boot."""
    c = _cli()
    if not (cfg.get("enabled") and c.cloud_configured(cfg)):
        return
    ok_ab = False
    st: dict[str, Any] = {}
    try:
        ok_ab, _, st = c.abort_cloud_start(cfg)
    except Exception:
        pass
    if not ok_ab:
        return
    try:
        with c.cluster_mutex(timeout_seconds=5.0):
            own = c.load_ownership(cfg)
            if isinstance(st, dict) and st.get("epoch") is not None:
                own["epoch"] = max(1, int(st.get("epoch") or own.get("epoch") or 1))
                if str(st.get("owner_id") or "").strip():
                    own["owner_id"] = str(st["owner_id"]).strip()
                    own["owner_name"] = str(st.get("owner_name") or own["owner_id"])
                elif int(st.get("epoch") or 0) == 0:
                    own["owner_id"] = str(cfg.get("node_id") or "")
                    own["owner_name"] = str(cfg.get("node_name") or own["owner_id"])
                own["last_manifest_sha256"] = str(st.get("manifest_sha256") or "")
            own["mc_state"] = target_mc_state
            own["transfer_state"] = "idle"
            c.save_ownership(own)
    except Exception:
        pass


def _local_start_definitely_stopped(cfg: dict[str, Any]) -> bool:
    """Return True only when both the local agent and Minecraft server are confirmed stopped."""
    c = _cli()
    try:
        agent_up = bool(c._agent_alive(cfg))
    except Exception:
        return False
    if agent_up:
        try:
            code_st, st = c._local_get(cfg, "/v1/local/status", timeout=3.0)
        except Exception:
            return False
        if code_st != 200 or not isinstance(st, dict):
            return False
        rt_agent = st.get("runtime") or {}
        op_phase = str((st.get("operation") or {}).get("phase") or "idle").strip().lower()
        if rt_agent.get("running") or st.get("managed_running") or op_phase in ("starting", "booting", "resuming"):
            return False
    try:
        from utils.process_guard import inspect_minecraft_runtime
        raw_vc = cfg.get("voicechat_port")
        vc_p = 0 if str(raw_vc).strip() == "0" else int(raw_vc or 24454)
        rt_os = inspect_minecraft_runtime(
            cfg.get("server_dir") or "",
            server_jar=str(cfg.get("server_jar") or "fabric-server-launch.jar"),
            tmux_session=str(cfg.get("tmux_session") or "mc-cardboard"),
            mc_port=int(cfg.get("mc_port") or 25565),
            vc_port=vc_p,
        )
        return not bool(rt_os.get("running"))
    except Exception:
        return False


def _handle_local_start_exception(
    cfg: dict[str, Any],
    exc: Exception,
    *,
    target_mc_state: str = "stopped",
) -> None:
    """Roll back the Cloud lock after a local start exception only when server & agent are confirmed stopped."""
    if _local_start_definitely_stopped(cfg):
        _rollback_failed_cloud_start(cfg, target_mc_state=target_mc_state)
        print(
            f"[FAIL] Local start failed ({exc}). Confirmed server is stopped; rolled back Cloud lock.",
            file=sys.stderr,
        )
    else:
        print(
            f"[WARN] Local start raised an error/timeout ({exc}), but the local agent or server "
            "may still be running or booting. Skipping Cloud lock rollback to prevent split-brain; "
            "run 'mcserver status' before retrying.",
            file=sys.stderr,
        )


def _ensure_systemd_playit_started(providers: list[str]) -> None:
    c = _cli()
    if "playit" in providers and c.has_systemd_playit() and not c._systemd_playit_active():
        r_ns = c.subprocess.run(["sudo", "-n", "systemctl", "start", "playit.service"], capture_output=True, timeout=10, check=False)
        if r_ns.returncode != 0 and c.sys.stdin.isatty():
            print("[INFO] playit.service requires sudo authentication to start...")
            r_int = c.subprocess.run(["sudo", "systemctl", "start", "playit.service"], check=False)
            if r_int.returncode == 0:
                for _ in range(10):
                    if c._systemd_playit_active():
                        break
                    c.time.sleep(0.3)


def _execute_local_start(
    cfg: dict[str, Any],
    mode: str,
    providers: list[str],
    *,
    box_title: str,
    preserve_paused_on_fail: bool = False,
) -> tuple[bool, dict[str, Any]]:
    """Invoke /v1/local/start with optional live TUI progress and print startup summary."""
    c = _cli()
    payload: dict[str, Any] = {
        "mode": mode,
        "providers": providers,
        "preserve_paused_on_fail": preserve_paused_on_fail,
        "from_wake": os.environ.get("MCSERVER_WAKE_STARTED", "0") == "1",
    }
    from utils.cluster_state import get_startup_timeout_seconds

    call_timeout = max(200.0, get_startup_timeout_seconds(cfg) + 30.0)
    if c.ui_is_live():
        def _start_call() -> tuple[int, dict[str, Any]]:
            return c._local_post(cfg, "/v1/local/start", payload, timeout=call_timeout)

        def _start_rows(el: float, tick: int) -> list[str]:
            rows = [
                c.format_status_row("spin", "Minecraft Server", c.detect_mc_log_stage(cfg["server_dir"], el), tick=tick),
            ]
            for pname, label in (("playit", "Playit.gg"), ("tailscale", "Tailscale"), ("azure", "Azure Relay")):
                if pname in providers:
                    rows.append(c.format_status_row("spin", label, "Connecting...", tick=tick))
                else:
                    rows.append(c.format_status_row("skip", label, "Not selected"))
            return rows

        (code, resp), elapsed_s = c.run_with_live_box(box_title, _start_call, _start_rows)
        if code != 200 or not resp.get("ok"):
            print(f"[FAIL] {resp.get('msg')}", file=sys.stderr)
            return False, resp
        prov_res = resp.get("providers") or {}
        c.print_startup_summary(
            cfg,
            mode,
            providers,
            prov_res,
            resp.get("pid"),
            elapsed_s,
            c.get_lan_ipv4(),
            c.collect_tailscale_info() if "tailscale" in providers else {},
        )
        return True, resp

    verb = "RESUMING" if preserve_paused_on_fail else "STARTUP"
    print(f"\n========== MCSERVER {verb} ({cfg['node_name']}) ==========")
    print(f"Cluster: {cfg.get('cluster_id', 'my-smp')} | Mode: {mode} | Providers: {', '.join(providers) if providers else 'None'}")
    print("Starting Minecraft server...")
    code, resp = c._local_post(cfg, "/v1/local/start", payload, timeout=call_timeout)
    if code != 200 or not resp.get("ok"):
        print(f"[FAIL] {resp.get('msg')}", file=sys.stderr)
        return False, resp

    prov_res = resp.get("providers") or {}
    for pname, pres in (prov_res.get("results") or {}).items():
        tag = "[ OK ]" if pres.get("ok") else "[WARN]"
        print(f"  {tag} {pname}: {pres.get('msg')}")

    print(f"[ OK ] Minecraft running (PID {resp.get('pid')})")
    _print_addresses(cfg, providers, prov_res)
    return True, resp


def cmd_win_on(cfg: dict[str, Any], args: list[str]) -> int:
    c = _cli()
    if cfg.get("enabled") and not c.has_cluster_perm(cfg, "can_host"):
        print("[FAIL] Hosting permission ('can_host') is disabled for this member.", file=sys.stderr)
        return 1
    skip_backup = False
    clean_args: list[str] = []
    for a in args:
        if a in ("--no-backup", "--skip-backup"):
            skip_backup = True
        else:
            clean_args.append(a)
    args = clean_args

    if not args:
        if not c.sys.stdin.isatty():
            print("Usage: mcserver on [local|public|crossplay <providers...>]", file=sys.stderr)
            return 2
        picked = _prompt_mode_and_providers()
        if picked is None:
            print("Cancelled.")
            return 130
        mode, providers = picked
    else:
        first = args[0].lower()
        rest = args[1:]
        if first == "local":
            if rest:
                print("Usage: mcserver on local", file=sys.stderr)
                return 2
            mode, providers = "local", []
        elif first == "public":
            if rest:
                print("Usage: mcserver on public", file=sys.stderr)
                return 2
            mode, providers = "crossplay", ["playit", "tailscale"]
        elif first == "crossplay":
            if not rest:
                if not c.sys.stdin.isatty():
                    providers = ["playit", "tailscale"]
                else:
                    picked_p = _prompt_providers()
                    if picked_p is None:
                        print("Cancelled.")
                        return 130
                    providers = picked_p
            else:
                try:
                    providers = _normalize_providers(rest)
                except ValueError as e:
                    print(f"[FAIL] {e}", file=sys.stderr)
                    return 2
            mode = "crossplay"
        else:
            print(f"Unknown mode '{args[0]}'. Use local, crossplay, or public.", file=sys.stderr)
            return 2

    _ensure_systemd_playit_started(providers)

    ok_ag, msg_ag = c.ensure_local_agent(cfg)
    if not ok_ag:
        print(f"[FAIL] {msg_ag}", file=sys.stderr)
        return 1

    try:
        code_pre, st_pre = c._local_get(cfg, "/v1/local/status")
        if code_pre == 200:
            rt_pre = st_pre.get("runtime") or {}
            if rt_pre.get("running") and not st_pre.get("managed_running"):
                mc_port = int(cfg.get("mc_port") or 25565)
                prof_lbl = cfg.get("profile_name") or cfg.get("cluster_id") or "default"
                print(
                    f"[FAIL] Port {mc_port} or Minecraft process is already running outside profile '{prof_lbl}'. "
                    "Stop the other server or use a different mc_port first.",
                    file=sys.stderr,
                )
                return 1
    except Exception:
        pass

    started_ok = False
    c._set_local_operation(cfg, "starting", "Checking cluster lock & peers...")
    try:
        rc_pre = c.cmd_pre_start(cfg, skip_backup=skip_backup)
        if rc_pre != 0:
            return rc_pre

        c._set_local_operation(cfg, "booting", "Starting Minecraft server...")
        try:
            ok_start, _resp = _execute_local_start(
                cfg,
                mode,
                providers,
                box_title=f"MC SERVER • STARTING ({cfg['node_name']})",
                preserve_paused_on_fail=False,
            )
        except Exception as exc:
            _handle_local_start_exception(cfg, exc, target_mc_state="stopped")
            return 1
        if not ok_start:
            _rollback_failed_cloud_start(cfg)
            return 1
        started_ok = True
        return 0
    finally:
        c._set_local_operation(cfg, "idle")


def _format_duration_short(seconds: int | None) -> str:
    if seconds is None:
        return "no timeout"
    sec = max(0, int(seconds))
    mins, rem = divmod(sec, 60)
    if mins and rem:
        return f"{mins}m {rem}s"
    if mins:
        return f"{mins}m"
    return f"{rem}s"


def cmd_win_pause(cfg: dict[str, Any], args: list[str] | None = None) -> int:
    """Stop only the Minecraft process while keeping active network services/providers running."""
    c = _cli()
    if cfg.get("enabled") and not c.has_cluster_perm(cfg, "can_host"):
        print("[FAIL] Hosting permission ('can_host') is disabled for this member.", file=sys.stderr)
        return 1
    force_pause = False
    for a in list(args or []):
        tok = a.strip().lower()
        if tok in ("--force", "-f", "--no-timeout", "--indefinite"):
            force_pause = True
        else:
            print("Usage: mcserver pause [--force]", file=sys.stderr)
            return 2

    if not c._agent_alive(cfg):
        rt_offline = c.inspect_minecraft_runtime(
            cfg["server_dir"],
            server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
            tmux_session=cfg.get("tmux_session", "mc-cardboard"),
            mc_port=int(cfg.get("mc_port", 25565)),
        )
        own_offline = c.load_ownership(cfg)
        if str(own_offline.get("mc_state") or "") == "paused" and not rt_offline["running"]:
            if force_pause and not own_offline.get("paused_force"):
                own_offline["paused_force"] = True
                own_offline["paused_until_epoch"] = None
                c.save_ownership(own_offline)
                print("[ OK ] Paused session updated to --force (providers kept active without timeout).")
                return 0
            print("[INFO] Minecraft is already paused. Run 'mcserver resume' to start it again, or 'mcserver off' for full shutdown.")
            return 0
        if rt_offline["running"]:
            print("[FAIL] Local MC Host Agent is not running, so running Java cannot be paused safely. Use 'mcserver off' instead.", file=sys.stderr)
            return 1
        print("[FAIL] Minecraft server is not running. Start it with 'mcserver on'.", file=sys.stderr)
        return 1

    code_st, st = c._local_get(cfg, "/v1/local/status")
    if code_st != 200 or not st.get("ok"):
        print(f"[FAIL] Could not query local agent status ({st.get('msg') or f'HTTP {code_st}'}).", file=sys.stderr)
        return 1
    rt_pre = st.get("runtime") or {}
    own_pre = st.get("ownership") or {}
    is_paused_now = str(own_pre.get("mc_state") or "") == "paused"
    if rt_pre.get("running") and not st.get("managed_running"):
        mc_port = int(cfg.get("mc_port") or 25565)
        print(f"[FAIL] Port {mc_port} or Minecraft process is running outside agent control.", file=sys.stderr)
        return 1
    if not rt_pre.get("running") and not st.get("managed_running") and not is_paused_now:
        print("[FAIL] Minecraft server is not running. Start it with 'mcserver on'.", file=sys.stderr)
        return 1

    c._set_local_operation(cfg, "pausing", "Pausing Minecraft (keeping providers active)...")
    try:
        if c.ui_is_live() and not is_paused_now:
            def _pause_call() -> tuple[int, dict[str, Any]]:
                return c._local_post(cfg, "/v1/local/pause", {"force": force_pause}, timeout=200.0)

            def _pause_rows(_el: float, tick: int) -> list[str]:
                return [
                    c.format_status_row("spin", "Minecraft Server", "Saving world & stopping Java...", tick=tick),
                    c.format_status_row("ok", "Providers", "Keeping active services running"),
                ]

            (code, resp), elapsed_s = c.run_with_live_box("MC SERVER • PAUSE", _pause_call, _pause_rows)
        else:
            if not c.ui_is_live() and not is_paused_now:
                print("\n========== PAUSE SERVER ==========")
                print("Saving & stopping Minecraft while keeping active services running...")
            elapsed_s = 0.0
            code, resp = c._local_post(cfg, "/v1/local/pause", {"force": force_pause}, timeout=200.0)

        if code != 200 or not resp.get("ok"):
            print(f"[FAIL] {resp.get('msg') or f'HTTP {code}'}", file=sys.stderr)
            return 1

        own_after = resp.get("ownership") or {}
        kept = list(own_after.get("active_providers") or [])
        prov_text = ", ".join(kept) if kept else "Local mode (no external providers)"
        rem_text = _format_duration_short(resp.get("remaining_seconds"))

        if resp.get("already_paused"):
            if resp.get("upgraded_to_force"):
                msg_line = "Upgraded pause to --force (auto-stop timer disabled)"
            elif own_after.get("paused_force"):
                msg_line = "Already paused (--force, no timeout)"
            else:
                msg_line = f"Already paused (services auto-stop in {rem_text})"
            if c.ui_is_live():
                print(c.format_status_row("ok", "Minecraft Server", msg_line, msg_width=0))
                print(c.format_status_row("ok", "Active Services", prov_text, msg_width=0))
            else:
                print(f"[INFO] {msg_line}. Kept active: {prov_text}.")
            return 0

        if c.ui_is_live():
            print()
            print(c.format_status_row("ok", "Minecraft Server", "Saved & paused (Java stopped cleanly)", f"{elapsed_s:.2f}s", msg_width=0))
            print(c.format_status_row("ok", "Active Services", f"Kept running: {prov_text}", msg_width=0))
            timer_desc = (
                "Disabled (--force): services stay active until 'mcserver resume' or 'mcserver off'"
                if force_pause
                else f"Services auto-stop after {rem_text} if idle ('mcserver pause --force' to keep longer)"
            )
            print(c.format_status_row("ok" if force_pause else "skip", "Pause Timer", timer_desc, msg_width=0))
        else:
            print(f"[ OK ] Minecraft paused safely (providers kept running: {prov_text}).")
            if force_pause:
                print("[INFO] Force-pause enabled: services will stay running until 'mcserver resume' or 'mcserver off'.")
            else:
                print(f"[INFO] Auto-cleanup timer: remaining services will auto-stop after {rem_text} to save RAM/credits.")
                print("       Need longer? Run: mcserver pause --force")
        print("       Commands like 'mcserver backup' / 'mcserver restore' now work safely.")
        if not force_pause:
            print("       Run 'mcserver status --watch' for a live countdown, or 'mcserver resume' / 'mcserver off'.")
        else:
            print("       Run 'mcserver resume' to restart Minecraft, or 'mcserver off' for full shutdown.")
        return 0
    finally:
        c._set_local_operation(cfg, "idle")


def cmd_win_resume(cfg: dict[str, Any], args: list[str] | None = None) -> int:
    """Resume a paused Minecraft server reusing its kept active services/providers."""
    c = _cli()
    if cfg.get("enabled") and not c.has_cluster_perm(cfg, "can_host"):
        print("[FAIL] Hosting permission ('can_host') is disabled for this member.", file=sys.stderr)
        return 1
    if args:
        print("Usage: mcserver resume", file=sys.stderr)
        return 2

    ok_ag, msg_ag = c.ensure_local_agent(cfg)
    if not ok_ag:
        print(f"[FAIL] {msg_ag}", file=sys.stderr)
        return 1

    code_st, st = c._local_get(cfg, "/v1/local/status")
    if code_st != 200 or not st.get("ok"):
        print(f"[FAIL] Could not query local agent status ({st.get('msg') or f'HTTP {code_st}'}).", file=sys.stderr)
        return 1

    rt_pre = st.get("runtime") or {}
    own = st.get("ownership") or c.load_ownership(cfg)
    if rt_pre.get("running") or st.get("managed_running"):
        print("[FAIL] Minecraft server is already running.", file=sys.stderr)
        return 1
    if str(own.get("mc_state") or "") != "paused":
        if own.get("last_pause_expired_at"):
            print(
                "[FAIL] Paused session auto-stopped after the 15-minute timeout to save resources. Run 'mcserver on' to start again.",
                file=sys.stderr,
            )
        else:
            print("[FAIL] Minecraft server is not paused. Run 'mcserver on' to start.", file=sys.stderr)
        return 1

    providers = list(
        own.get("paused_providers")
        if own.get("paused_providers") is not None
        else (
            own.get("requested_providers")
            if own.get("requested_providers") is not None
            else (own.get("active_providers") or [])
        )
    )
    mode = str(own.get("paused_mode") or ("crossplay" if providers else "local"))
    _ensure_systemd_playit_started(providers)

    acquired_cloud = False
    c._set_local_operation(cfg, "resuming", "Checking cluster lock & resuming Minecraft...")
    try:
        rc_pre, pre_info = c.cmd_pre_resume(cfg)
        if rc_pre != 0:
            return rc_pre
        acquired_cloud = bool((pre_info or {}).get("acquired_cloud"))

        c._set_local_operation(cfg, "booting", "Resuming Minecraft server...")
        try:
            ok_start, _resp = _execute_local_start(
                cfg,
                mode,
                providers,
                box_title=f"MC SERVER • RESUMING ({cfg['node_name']})",
                preserve_paused_on_fail=True,
            )
        except Exception as exc:
            if acquired_cloud:
                _handle_local_start_exception(cfg, exc, target_mc_state="paused")
            else:
                print(f"[FAIL] Local resume failed: {exc}", file=sys.stderr)
            return 1
        if not ok_start:
            if acquired_cloud:
                _rollback_failed_cloud_start(cfg, target_mc_state="paused")
            return 1
        return 0
    finally:
        c._set_local_operation(cfg, "idle")
        if acquired_cloud and c.load_ownership(cfg).get("mc_state") != "running":
            c.release_cloud_reservation(cfg)


def _stop_systemd_playit_if_needed() -> bool:
    """Stop active Linux playit.service on the user's TTY when agent's non-interactive sudo couldn't.

    Returns True when no orphaned playit.service remains active (or when shared by another running profile).
    """
    c = _cli()
    if not (c.has_systemd_playit() and c._systemd_playit_active()):
        return True
    if c.other_profiles_using_playit(c.get_cluster_state_dir()):
        return True
    r_ns = c.subprocess.run(["sudo", "-n", "systemctl", "stop", "playit.service"], capture_output=True, timeout=10, check=False)
    if r_ns.returncode != 0 and c.sys.stdin.isatty():
        print("[INFO] Stopping playit.service requires sudo authentication...")
        c.subprocess.run(["sudo", "systemctl", "stop", "playit.service"], check=False)
    return not c._systemd_playit_active()


def cmd_win_off(cfg: dict[str, Any], *, skip_backup_prompt: bool = False) -> int:
    c = _cli()
    if cfg.get("enabled") and not c.has_cluster_perm(cfg, "can_host"):
        print("[FAIL] Hosting permission ('can_host') is disabled for this member.", file=sys.stderr)
        return 1
    ok_ag, msg_ag = c.ensure_local_agent(cfg)
    if not ok_ag:
        print(f"[FAIL] {msg_ag}", file=sys.stderr)
        return 1

    code_st, st = c._local_get(cfg, "/v1/local/status")
    was_running = bool(code_st == 200 and (st.get("managed_running") or (st.get("runtime") or {}).get("running")))
    was_paused = bool(code_st == 200 and str((st.get("ownership") or {}).get("mc_state") or "") == "paused")

    c._set_local_operation(cfg, "stopping", "Stopping Minecraft server...")
    try:
        if was_running and c.ui_is_live():
            def _stop_call() -> tuple[int, dict[str, Any]]:
                return c._local_post(cfg, "/v1/local/stop", {}, timeout=200.0)

            def _stop_rows(el: float, tick: int) -> list[str]:
                st_kind = "warn_spin" if el > 20 else "spin"
                msg = "Saving chunks & stopping..." if el <= 20 else "Saving worlds (slow)..."
                return [
                    c.format_status_row(st_kind, "Minecraft Server", msg, tick=tick),
                    c.format_status_row("spin", "Providers", "Stopping providers (TS preserved)...", tick=tick),
                ]

            (code, resp), elapsed_stop = c.run_with_live_box("MC SERVER • SHUTDOWN", _stop_call, _stop_rows)
            if code != 200 or not resp.get("ok"):
                print(f"[FAIL] {resp.get('msg')}", file=sys.stderr)
                return 1
            playit_clean = c._stop_systemd_playit_if_needed()
            print()
            print(c.format_status_row("ok", "Minecraft Server", "Saved & stopped safely", f"{elapsed_stop:.2f}s", msg_width=0))
            if playit_clean:
                print(c.format_status_row("ok", "Providers", "Stopped (personal Tailscale preserved)", msg_width=0))
            else:
                print(c.format_status_row("warn", "Providers", "playit.service still running (Tailscale preserved)", msg_width=0))
        else:
            if not was_running:
                stop_timeout = 200.0 if code_st != 200 else 60.0
                code, resp = c._local_post(cfg, "/v1/local/stop", {}, timeout=stop_timeout)
                if code != 200 or not resp.get("ok"):
                    print(f"[FAIL] {resp.get('msg')}", file=sys.stderr)
                    return 1
                playit_clean = c._stop_systemd_playit_if_needed()
                if c.ui_is_live():
                    print()
                    print(
                        c.format_status_row(
                            "ok" if was_paused else "skip",
                            "Minecraft Server",
                            "Paused session closed cleanly" if was_paused else "Already stopped",
                            msg_width=0,
                        )
                    )
                    if playit_clean:
                        print(
                            c.format_status_row(
                                "ok",
                                "Providers",
                                "Stopped remaining providers (Tailscale preserved)" if was_paused else "Verified clean (Tailscale preserved)",
                                msg_width=0,
                            )
                        )
                    else:
                        print(c.format_status_row("warn", "Providers", "playit.service still running (Tailscale preserved)", msg_width=0))
                    print()
                else:
                    if playit_clean:
                        if was_paused:
                            print("\n[ OK ] Paused session ended & remaining providers stopped cleanly (personal Tailscale preserved).")
                        else:
                            print("\n[INFO] Minecraft is already stopped (providers verified clean; personal Tailscale preserved).")
                    else:
                        print("\n[WARN] Minecraft is stopped, but playit.service is still running.")
                if not was_paused:
                    if cfg.get("enabled") and c.cloud_configured(cfg):
                        ok_cs, msg_cs, cs = c.fetch_cloud_state(cfg)
                        if not ok_cs:
                            try:
                                with c.cluster_mutex(timeout_seconds=5.0):
                                    own_pend = c.load_ownership(cfg)
                                    own_owner = str(own_pend.get("owner_id") or "")
                                    my_id_cur = str(cfg.get("node_id") or "")
                                    if not own_owner or own_owner == my_id_cur:
                                        own_pend["pending_cloud_sync"] = True
                                        c.save_ownership(own_pend)
                            except Exception:
                                pass
                            print(
                                f"[WARN] Server stopped locally, but could not verify Cloud state ({msg_cs}). "
                                "Marked pending_cloud_sync; run 'mcserver sync-push' once online.",
                                file=sys.stderr,
                            )
                            return 1
                        if (
                            str(cs.get("owner_id") or "") == str(cfg.get("node_id") or "")
                            and (str(cs.get("mc_state") or "") == "running" or str(cs.get("sync_state") or "") != "synced")
                        ):
                            print("[INFO] Cloud still marks your session as running/dirty — syncing & releasing Cloud lock...")
                            return c.cmd_post_stop(cfg)
                    return 0

            if was_running:
                print("\n========== SHUTDOWN ==========")
                print("Sending graceful save-all + stop to Minecraft...")
                code, resp = c._local_post(cfg, "/v1/local/stop", {}, timeout=200.0)
                if code != 200 or not resp.get("ok"):
                    print(f"[FAIL] {resp.get('msg')}", file=sys.stderr)
                    return 1
                playit_clean = c._stop_systemd_playit_if_needed()
                if playit_clean:
                    print("[ OK ] Minecraft stopped safely & providers cleaned up (personal Tailscale preserved).")
                else:
                    print("[WARN] Minecraft stopped safely, but playit.service is still running (personal Tailscale preserved).")

        if (was_running or was_paused) and not skip_backup_prompt and os.environ.get("MCSERVER_SKIP_BACKUP_PROMPT", "0") != "1" and c.sys.stdin.isatty():
            try:
                ans = input("Create verified local backup (changes-only)? [y/N] (default N): ").strip().upper() or "N"
            except EOFError:
                ans = "N"
            if ans == "Y":
                print("Creating verified backup...")
                b_code, b_resp = c._local_post(cfg, "/v1/local/backup", {"mode": "diff"}, timeout=600.0)
                if b_code == 200 and b_resp.get("ok"):
                    backup_name = str(b_resp.get("name") or "")
                    if backup_name:
                        print(f"[ OK ] Verified backup created: {backup_name}")
                    else:
                        print(f"[ OK ] {b_resp.get('msg') or 'No changes since last Full backup.'}")
                else:
                    print(f"[WARN] Backup failed: {b_resp.get('msg')}")

        if was_running or was_paused:
            rc_post = c.cmd_post_stop(cfg)
            if rc_post != 0:
                return rc_post
        return 0
    finally:
        c._set_local_operation(cfg, "idle")


def cmd_restart(cfg: dict[str, Any]) -> int:
    """Stop Minecraft cleanly and bring it back up with previously active providers."""
    c = _cli()
    if cfg.get("enabled") and not c.has_cluster_perm(cfg, "can_host"):
        print("[FAIL] Hosting permission ('can_host') is disabled for this member.", file=sys.stderr)
        return 1
    code_st, st = c._local_get(cfg, "/v1/local/status") if c._agent_alive(cfg) else (500, {})
    provs = ((st.get("ownership") or {}).get("active_providers")) or []
    rc = c.cmd_win_off(cfg, skip_backup_prompt=True)
    if rc != 0:
        return rc
    return c.cmd_win_on(cfg, ["crossplay"] + provs if provs else ["local"])


def cmd_win_backup(cfg: dict[str, Any], rest: list[str] | None = None) -> int:
    c = _cli()
    if cfg.get("enabled") and not c.has_cluster_perm(cfg, "can_backup"):
        print("[FAIL] Backup permission ('can_backup') is disabled for this member.", file=sys.stderr)
        return 1
    args_list = list(rest or [])
    mode = "diff"
    if len(args_list) == 1 and args_list[0].lower() in ("all", "--all", "full", "--full"):
        mode = "full"
    elif args_list:
        print("[FAIL] Usage: mcserver backup [all]", file=sys.stderr)
        return 2

    srv_raw = str(cfg.get("server_dir") or "").strip()
    srv_dir = Path(srv_raw).expanduser() if srv_raw else None
    if srv_dir is None or not srv_dir.is_dir():
        print(f"[FAIL] Server directory not found: {srv_raw or '(unset)'}", file=sys.stderr)
        return 1

    with c.cluster_mutex(timeout_seconds=10.0):
        rt = c.inspect_minecraft_runtime(
            cfg["server_dir"],
            server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
            tmux_session=cfg.get("tmux_session", "mc-cardboard"),
            mc_port=int(cfg.get("mc_port", 25565)),
        )
        if rt["running"]:
            print("[FAIL] Minecraft is currently running. Run 'mcserver off' first for a consistent backup.", file=sys.stderr)
            return 1
        marked_op = bool(c._agent_alive(cfg))
        if marked_op:
            c._set_local_operation(cfg, "backup", "Creating verified backup")
            try:
                c._local_post(cfg, "/v1/local/wake/suspend", {}, timeout=3.0)
            except Exception:
                pass
    if not c.ui_is_live():
        lbl_hdr = "FULL BACKUP" if mode == "full" else "INCREMENTAL BACKUP"
        print(f"\n========== {lbl_hdr} ==========")
    try:
        try:
            res, bkp_s = c.run_with_progress_box(
                "MC SERVER • FULL BACKUP" if mode == "full" else "MC SERVER • BACKUP",
                lambda cb: c.backup_manager.create_smart_backup(
                    cfg["server_dir"],
                    cfg["backups_dir"],
                    mode=mode,
                    keep=int(cfg.get("backup_retention", 10)),
                    progress_cb=cb,
                    cluster_id=str(cfg.get("cluster_id") or ""),
                ),
                label="Full Archive" if mode == "full" else "Diff Archive",
            )
        except Exception as exc:
            print(f"[FAIL] Backup failed: {exc}", file=sys.stderr)
            return 1
    finally:
        if marked_op:
            c._set_local_operation(cfg, "idle")
            try:
                c._local_post(cfg, "/v1/local/wake/sync", {}, timeout=3.0)
            except Exception:
                pass
    kind = str(res.get("kind") or "")
    arc = res.get("archive")
    if kind == "unchanged":
        msg = str(res.get("msg") or "No changes since last Full backup.")
        print(c.format_status_row("skip", "Backup Skipped", msg, f"{bkp_s:.2f}s", msg_width=0) if c.ui_is_live() else f"[ OK ] {msg}")
        return 0
    arc_name = Path(arc).name if arc else "-"
    detail = res.get("msg") or arc_name
    try:
        with c.cluster_mutex(timeout_seconds=5.0):
            own_h = c.load_ownership(cfg)
            c.append_history(own_h, "backup_created", f"by={cfg.get('node_id') or '-'} kind={kind} name={arc_name}")
            c.save_ownership(own_h)
    except Exception:
        pass
    print(c.format_status_row("ok", "Backup Verified", detail, f"{bkp_s:.2f}s", msg_width=0) if c.ui_is_live() else f"[ OK ] Verified backup: {detail}")
    return 0


def cmd_win_restore(cfg: dict[str, Any], rest: list[str]) -> int:
    c = _cli()
    if cfg.get("enabled") and not c.has_cluster_perm(cfg, "can_backup"):
        print("[FAIL] Backup/restore permission ('can_backup') is disabled for this member.", file=sys.stderr)
        return 1
    rt = c.inspect_minecraft_runtime(
        cfg["server_dir"],
        server_jar=cfg.get("server_jar", "server.jar"),
        tmux_session=cfg.get("tmux_session", ""),
        mc_port=int(cfg.get("mc_port", 25565)),
    )
    if rt["running"]:
        print("[FAIL] Stop Minecraft first ('mcserver off') before restoring a backup.", file=sys.stderr)
        return 1

    archives = c.backup_manager.list_tar_backups(cfg["backups_dir"], include_delta=True)
    if not archives:
        print(f"[FAIL] No verified backups found in {cfg['backups_dir']}", file=sys.stderr)
        return 1

    force_restore = False
    pos_args = []
    for tok in rest:
        if tok.strip() in ("--force", "-f"):
            force_restore = True
        else:
            pos_args.append(tok)

    target: Path | None = None
    if pos_args:
        sel = pos_args[0].strip()
        if sel.isdigit() and 1 <= int(sel) <= len(archives):
            target = Path(archives[int(sel) - 1]["path"])
        else:
            cand = Path(sel).expanduser()
            target = cand if cand.is_file() else (Path(cfg["backups_dir"]).expanduser() / sel)
    else:
        if not c.sys.stdin.isatty():
            print("Usage: mcserver restore <backup.tar.gz | index> [--force]", file=sys.stderr)
            return 2
        print("\n========== AVAILABLE BACKUPS ==========")
        for idx, arc in enumerate(archives[:15], 1):
            badge = "verified" if arc.get("verified") else "unverified"
            kind = arc.get("kind")
            if kind == "delta":
                kind_lbl = "Delta Pre-Sync"
                extra = ""
            elif kind == "diff":
                kind_lbl = "Diff"
                base_n = arc.get("base_archive") or "?"
                extra = f", base={base_n}" if arc.get("base_verified") else f", MISSING BASE={base_n}"
            else:
                kind_lbl = "Full"
                extra = ""
            cid_tag = f", cluster={arc['cluster_id']}" if arc.get("cluster_id") else ", legacy-untagged"
            print(f"  [{idx:2d}] [{kind_lbl}] {arc['name']} ({arc['size_mb']} MB, {badge}{cid_tag}{extra})")
        try:
            pick = input("Choose backup number to restore (or Enter to cancel): ").strip()
        except EOFError:
            pick = ""
        if not pick:
            print("Restore cancelled.")
            return 0
        if not pick.isdigit() or not (1 <= int(pick) <= len(archives)):
            print("[FAIL] Invalid backup selection.", file=sys.stderr)
            return 1
        target = Path(archives[int(pick) - 1]["path"])

    if not target or not target.is_file():
        print(f"[FAIL] Backup file not found: {target}", file=sys.stderr)
        return 1

    om = c.backup_manager.read_backup_owner_meta(target)
    if not om.get("cluster_id") and not om.get("server_dir"):
        print(
            f"[WARN ] Backup '{target.name}' has no server/cluster ID tag (legacy archive); "
            f"in a shared backups folder this could belong to another server.",
        )
        if not force_restore:
            if not c.sys.stdin.isatty():
                print(
                    "[FAIL] Refusing unverified legacy archive restore non-interactively without --force.",
                    file=sys.stderr,
                )
                return 1
            try:
                ans = input(f"Restore legacy backup '{target.name}' into '{cfg['server_dir']}'? [y/N]: ").strip().lower()
            except EOFError:
                ans = ""
            if ans not in ("y", "yes"):
                print("Restore cancelled.")
                return 0

    with c.cluster_mutex(timeout_seconds=10.0):
        rt_chk = c.inspect_minecraft_runtime(
            cfg["server_dir"],
            server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
            tmux_session=cfg.get("tmux_session", ""),
            mc_port=int(cfg.get("mc_port", 25565)),
        )
        if rt_chk["running"]:
            print("[FAIL] Stop Minecraft first ('mcserver off') before restoring a backup.", file=sys.stderr)
            return 1
        marked_op = bool(c._agent_alive(cfg))
        if marked_op:
            c._set_local_operation(cfg, "restore", f"Restoring {target.name}")
            try:
                c._local_post(cfg, "/v1/local/wake/suspend", {}, timeout=3.0)
            except Exception:
                pass
    try:
        srv_p = Path(cfg["server_dir"]).expanduser()
        if srv_p.is_dir() and c.backup_manager._collect_server_entries(srv_p):
            try:
                safety_arc = c.backup_manager.create_verified_tar_backup(
                    cfg["server_dir"],
                    cfg["backups_dir"],
                    keep=1000,
                    cluster_id=str(cfg.get("cluster_id") or ""),
                )
                print(f"[ OK ] Pre-restore safety backup created: {safety_arc.name}")
            except Exception as e:
                print(f"[FAIL] Safety backup before restore failed, nothing changed: {e}", file=sys.stderr)
                return 1

        if not c.ui_is_live():
            print(f"[INFO] Verifying & restoring {target.name} into {cfg['server_dir']}...")
        try:
            (ok_res, res_msg), rst_s = c.run_with_progress_box(
                "MC SERVER • RESTORE",
                lambda cb: c.backup_manager.restore_tar_backup(
                    target,
                    cfg["server_dir"],
                    progress_cb=cb,
                    cluster_id=str(cfg.get("cluster_id") or ""),
                    force=force_restore,
                ),
                label="Verify & Restore",
            )
        except Exception as e:
            print(f"[FAIL] Restore aborted safely (previous files preserved): {e}", file=sys.stderr)
            return 1
    finally:
        if marked_op:
            c._set_local_operation(cfg, "idle")
            try:
                c._local_post(cfg, "/v1/local/wake/sync", {}, timeout=3.0)
            except Exception:
                pass
    if not ok_res:
        print(f"[FAIL] Restore aborted safely: {res_msg}", file=sys.stderr)
        return 1
    try:
        with c.cluster_mutex(timeout_seconds=5.0):
            own_h = c.load_ownership(cfg)
            c.append_history(own_h, "backup_restored", f"by={cfg.get('node_id') or '-'} name={target.name} force={force_restore}")
            c.save_ownership(own_h)
    except Exception:
        pass
    print(c.format_status_row("ok", "Restore Complete", target.name, f"{rst_s:.2f}s", msg_width=0) if c.ui_is_live() else f"[ OK ] Restored backup '{target.name}'.")
    return 0


def _build_console_child_cmd(cfg: dict[str, Any], *, server_override: str = "") -> tuple[list[str], dict[str, str]]:
    c = _cli()
    py_exe = c.sys.executable
    if _is_windows() and py_exe.lower().endswith("pythonw.exe"):
        pe = Path(py_exe).with_name("python.exe")
        if pe.is_file():
            py_exe = str(pe)
    cli_path = Path(c.__file__).resolve()
    cmd = [py_exe, str(cli_path)]
    prof_name = str(server_override or cfg.get("profile_name") or "").strip()
    if prof_name and c.find_profile(prof_name):
        cmd.extend(["--server", prof_name])
    cmd.extend(["console", "--inline", "--pause-on-stop"])
    env = c.os.environ.copy()
    env["MC_CLUSTER_STATE_DIR"] = str(c.get_cluster_state_dir().resolve())
    return cmd, env


def _open_console_window(cfg: dict[str, Any], *, server_override: str = "") -> tuple[bool, str]:
    c = _cli()
    title = f"Minecraft Console ({cfg.get('cluster_id') or cfg.get('profile_name') or 'mcserver'})"
    child_cmd, child_env = _build_console_child_cmd(cfg, server_override=server_override)
    repo_dir = str(Path(c.__file__).resolve().parent)

    if _is_windows():
        try:
            cflags = getattr(c.subprocess, "CREATE_NEW_CONSOLE", 0x00000010)
            c.subprocess.Popen(
                child_cmd,
                cwd=repo_dir,
                env=child_env,
                creationflags=cflags,
            )
            return True, "Windows console window launched"
        except Exception as e:
            return False, str(e)

    candidates: list[tuple[str, list[str]]] = [
        ("ptyxis", ["--new-window", "-T", title, "--", *child_cmd]),
        ("gnome-terminal", [f"--title={title}", "--", *child_cmd]),
        ("kgx", ["--title", title, "-e", *child_cmd]),
        ("konsole", ["-p", f"tabtitle={title}", "-e", *child_cmd]),
        ("xfce4-terminal", ["--title", title, "-x", *child_cmd]),
        ("mate-terminal", ["--title", title, "-x", *child_cmd]),
        ("kitty", ["--title", title, *child_cmd]),
        ("alacritty", ["--title", title, "-e", *child_cmd]),
        ("xterm", ["-T", title, "-e", *child_cmd]),
    ]
    for bin_name, extra_args in candidates:
        exe = c.shutil.which(bin_name)
        if not exe:
            continue
        try:
            proc = c.subprocess.Popen(
                [exe, *extra_args],
                cwd=repo_dir,
                env=child_env,
                stdin=c.subprocess.DEVNULL,
                stdout=c.subprocess.DEVNULL,
                stderr=c.subprocess.DEVNULL,
                start_new_session=True,
            )
            c.time.sleep(0.2)
            rc = proc.poll()
            if rc is not None and rc != 0:
                continue
            return True, f"Opened in {bin_name}"
        except Exception:
            continue
    return False, "No supported GUI terminal emulator found"


def cmd_win_console(
    cfg: dict[str, Any],
    *,
    inline: bool = False,
    force_window: bool = False,
    pause_on_stop: bool = False,
    server_override: str = "",
) -> int:
    c = _cli()
    c_mode = str(cfg.get("console_mode") or "").strip().lower()
    if c_mode == "disabled" or not (c.is_console_allowed(cfg) or c_mode == "restricted"):
        print("[FAIL] Console access is disabled on this host.", file=sys.stderr)
        return 1
    if not c._agent_alive(cfg):
        print("[FAIL] Minecraft server agent is not running.", file=sys.stderr)
        return 1
    code, st = c._local_get(cfg, "/v1/local/console/logs?n=150")
    if code == 403:
        print(f"[FAIL] {st.get('msg') or 'Console access is disabled by cluster policy.'}", file=sys.stderr)
        return 1
    if code != 200 or not st.get("running"):
        print("[FAIL] Minecraft server is not running.", file=sys.stderr)
        return 1

    has_gui = _is_windows() or bool(c.os.environ.get("DISPLAY") or c.os.environ.get("WAYLAND_DISPLAY"))
    want_window = (not inline) and (force_window or (has_gui and c.sys.stdin.isatty() and c.sys.stdout.isatty()))
    if want_window:
        ok_win, msg_win = _open_console_window(cfg, server_override=server_override)
        if ok_win:
            print("[ OK ] Opened Minecraft console in a new window (close or '.detach' anytime — server stays running).")
            return 0
        print(f"[WARN] Could not open separate console window ({msg_win}); attaching inline.")

    if _is_windows():
        try:
            import ctypes
            ctypes.windll.kernel32.SetConsoleTitleW(
                f"Minecraft Console ({cfg.get('cluster_id') or cfg.get('profile_name') or 'mcserver'})"
            )
        except Exception:
            pass

    print("========== MINECRAFT CONSOLE (type commands; Ctrl+C or '.detach' to exit console) ==========")
    seen = list(st.get("logs") or [])
    for line in seen:
        print(line)

    stop_evt = threading.Event()
    server_stopped_evt = threading.Event()
    io_lock = threading.Lock()
    rl: Any = None
    hist_path: Path | None = None
    if c.sys.stdin.isatty() and c.sys.stdout.isatty():
        try:
            import readline as _rl

            rl = _rl
            rl.set_history_length(500)
            hist_path = c.get_cluster_state_dir() / "console_history.txt"
            if hist_path.is_file():
                rl.read_history_file(str(hist_path))
        except Exception:
            rl = None

    def _emit_lines(lines: list[str]) -> None:
        if not lines:
            return
        with io_lock:
            if rl is not None:
                buf = rl.get_line_buffer()
                c.sys.stdout.write("\r\x1b[2K")
                for ln in lines:
                    c.sys.stdout.write(ln + "\n")
                c.sys.stdout.write(f"> {buf}")
                c.sys.stdout.flush()
            else:
                for ln in lines:
                    print(ln, flush=True)

    def _poll() -> None:
        nonlocal seen
        while not stop_evt.is_set():
            try:
                rc_log, d = c._local_get(cfg, "/v1/local/console/logs?n=150", timeout=2.5)
                if rc_log != 200 or not d.get("running"):
                    _emit_lines(["", "[INFO] Minecraft server stopped."])
                    server_stopped_evt.set()
                    stop_evt.set()
                    break
                cur = list(d.get("logs") or [])
                overlap = 0
                for k in range(min(len(seen), len(cur)), 0, -1):
                    if seen[-k:] == cur[:k]:
                        overlap = k
                        break
                new_lines = cur[overlap:]
                _emit_lines(new_lines)
                seen = cur
            except Exception:
                pass
            stop_evt.wait(0.35)

    t = threading.Thread(target=_poll, daemon=True)
    t.start()
    try:
        while not stop_evt.is_set():
            if rl is not None:
                try:
                    line = input("> ")
                except EOFError:
                    break
            else:
                line = c.sys.stdin.readline()
                if not line:
                    break
            cmd = line.strip()
            if cmd == ".detach":
                break
            if cmd:
                rc_s, resp_s = c._local_post(cfg, "/v1/local/console/send", {"cmd": cmd}, timeout=5.0)
                if rc_s == 403:
                    _emit_lines([f"[DENIED] {(resp_s or {}).get('msg') or 'Command blocked by console policy.'}"])
                elif rc_s != 200 or not (resp_s or {}).get("ok"):
                    _emit_lines([f"[WARN] {(resp_s or {}).get('msg') or f'Command failed (HTTP {rc_s})'}"])
    except KeyboardInterrupt:
        pass
    finally:
        stop_evt.set()
        if rl is not None and hist_path is not None:
            try:
                hist_path.parent.mkdir(parents=True, exist_ok=True)
                rl.write_history_file(str(hist_path))
            except Exception:
                pass
    if pause_on_stop and server_stopped_evt.is_set() and c.sys.stdin.isatty():
        try:
            input("\nPress Enter to close console window...")
        except Exception:
            pass
    else:
        print("\nDetached from console (server continues running).")
    return 0


def _pmw_commit_stamp_path() -> Path:
    c = _cli()
    return Path(c.__file__).resolve().parent / ".pmw_commit"


def _local_repo_commit_sha() -> str:
    import re as _re

    c = _cli()
    repo_root = Path(c.__file__).resolve().parent
    stamp = _pmw_commit_stamp_path()
    if stamp.is_file():
        try:
            raw = stamp.read_text(encoding="utf-8", errors="replace").strip().lower()
            if _re.fullmatch(r"[0-9a-f]{40}", raw):
                return raw
        except OSError:
            pass
    if (repo_root / ".git").exists():
        try:
            kw = {"creationflags": getattr(c.subprocess, "CREATE_NO_WINDOW", 0)} if _is_windows() else {}
            r = c.subprocess.run(
                ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=1.5,
                check=False,
                **kw,
            )
            if r.returncode == 0:
                cand = (r.stdout or "").strip().lower()
                if _re.fullmatch(r"[0-9a-f]{40}", cand):
                    return cand
        except Exception:
            pass
    return ""


def _fetch_remote_branch_sha(repo: str, branch: str, timeout: float = 2.5) -> str:
    import re as _re

    c = _cli()
    if c.requests is None:
        return ""
    req_timeout = (min(1.0, float(timeout)), float(timeout))
    try:
        r = c.requests.get(
            f"https://github.com/{repo}.git/info/refs?service=git-upload-pack",
            timeout=req_timeout,
        )
        if r.status_code == 200:
            m = _re.search(rf"([0-9a-f]{{40}})[ \t]+refs/heads/{_re.escape(branch)}(?:[\x00\s]|$)", r.text or "", _re.I)
            if m:
                return m.group(1).lower()
    except Exception:
        pass
    if float(timeout) <= 2.0:
        return ""
    try:
        r_api = c.requests.get(
            f"https://api.github.com/repos/{repo}/commits/{branch}",
            headers={"Accept": "application/vnd.github.sha"},
            timeout=req_timeout,
        )
        if r_api.status_code == 200:
            cand = (r_api.text or "").strip().lower()
            if _re.fullmatch(r"[0-9a-f]{40}", cand):
                return cand
    except Exception:
        pass
    return ""


def _any_local_mc_running(cfg: dict[str, Any]) -> bool:
    c = _cli()
    try:
        if str(c.load_ownership(cfg).get("mc_state") or "") == "paused":
            return True
    except Exception:
        pass
    try:
        if c.inspect_minecraft_runtime(
            cfg["server_dir"],
            server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
            tmux_session=cfg.get("tmux_session", "mc-cardboard"),
            mc_port=int(cfg.get("mc_port", 25565)),
        )["running"]:
            return True
    except Exception:
        pass
    try:
        for prof in c.list_server_profiles():
            pcfg = prof.get("config") or {}
            sdir = str(pcfg.get("server_dir") or "").strip()
            if not sdir:
                continue
            pstate = str(prof.get("state_dir") or "").strip()
            if pstate:
                try:
                    own_raw = json.loads((Path(pstate) / "cluster_ownership.json").read_text(encoding="utf-8"))
                    if isinstance(own_raw, dict) and str(own_raw.get("mc_state") or "") == "paused":
                        return True
                except Exception:
                    pass
            if c.inspect_minecraft_runtime(
                sdir,
                server_jar=str(pcfg.get("server_jar") or "fabric-server-launch.jar"),
                tmux_session=str(pcfg.get("tmux_session") or "mc-cardboard"),
                mc_port=int(pcfg.get("mc_port") or 25565),
            )["running"]:
                return True
    except Exception:
        pass
    return False


def cmd_launch_check(cfg: dict[str, Any], *, record_sha: str = "", record_current: bool = False) -> int:
    """Fast desktop-shortcut update check. Exits 42 with 'UPDATE <sha>' when a newer main commit exists."""
    import os as _os
    import re as _re

    repo = (_os.environ.get("MCH_GITHUB_REPO") or "shivam238/passmyworld-cli").strip()
    branch = (_os.environ.get("MCH_UPDATE_BRANCH") or "main").strip()

    if record_current:
        sha = _local_repo_commit_sha() or _fetch_remote_branch_sha(repo, branch, timeout=2.0)
        if _re.fullmatch(r"[0-9a-f]{40}", sha or ""):
            try:
                _pmw_commit_stamp_path().write_text(sha.lower(), encoding="utf-8")
                print(f"RECORDED {sha[:7]}")
            except OSError:
                pass
        return 0

    if record_sha:
        clean = record_sha.strip().lower()
        if not _re.fullmatch(r"[0-9a-f]{40}", clean):
            return 2
        try:
            _pmw_commit_stamp_path().write_text(clean, encoding="utf-8")
        except OSError:
            return 1
        print(f"RECORDED {clean[:7]}")
        return 0

    if _any_local_mc_running(cfg):
        print("SKIP running")
        return 0

    remote_sha = _fetch_remote_branch_sha(repo, branch, timeout=1.5)
    if not remote_sha:
        print("SKIP offline")
        return 0

    local_sha = _local_repo_commit_sha()
    if local_sha and local_sha.lower() == remote_sha.lower():
        print(f"CURRENT {local_sha[:7]}")
        return 0

    print(f"UPDATE {remote_sha}")
    return 42


def _resolve_installed_repo_root() -> Path:
    c = _cli()
    cand = Path(c.__file__).resolve().parent
    if (cand / "mc_cli.py").is_file():
        return cand
    env_dir = os.environ.get("MC_HOST_MANAGER_DIR", "").strip()
    if env_dir and (Path(env_dir) / "mc_cli.py").is_file():
        return Path(env_dir).resolve()
    return Path.home() / ".local" / "share" / "mc-host-manager" / "repo"


def _exec_temp_script(src_path: Path, args: list[str], *, label: str, replace_process: bool = True) -> int:
    import tempfile

    if not src_path.is_file():
        print(f"[FAIL] {label} script not found: {src_path}", file=sys.stderr)
        return 1
    if _is_windows():
        tmp_dir = Path(tempfile.gettempdir())
        tmp_copy = tmp_dir / f"pmw-cli-{label}-{os.getpid()}.bat"
        tmp_copy.write_bytes(src_path.read_bytes())
        try:
            res = subprocess.run(["cmd.exe", "/c", "call", str(tmp_copy), "--no-pause", *args], check=False)
            return int(res.returncode)
        finally:
            tmp_copy.unlink(missing_ok=True)

    fd, tmp_name = tempfile.mkstemp(prefix=f"pmw-cli-{label}-", suffix=".sh")
    os.close(fd)
    tmp_copy = Path(tmp_name)
    tmp_copy.write_bytes(src_path.read_bytes())
    os.chmod(tmp_copy, 0o700)
    cmd_argv = [
        "bash",
        "-c",
        'rc=0; bash "$1" "${@:2}" || rc=$?; rm -f "$1"; exit "$rc"',
        "_",
        str(tmp_copy),
        *args,
    ]
    if replace_process:
        os.execvp("bash", cmd_argv)
        return 0
    try:
        res = subprocess.run(cmd_argv, check=False)
        return int(res.returncode)
    finally:
        tmp_copy.unlink(missing_ok=True)


def _run_maintenance_script(
    cfg: dict[str, Any],
    *,
    label: str,
    action_gerund: str,
    win_rel: str,
    linux_rel: str,
    args: list[str] | None = None,
    replace_process: bool = True,
) -> int:
    if _any_local_mc_running(cfg):
        print(
            f"[FAIL] Minecraft server is currently running or paused on a local profile. "
            f"Run 'mcserver off' first before {action_gerund}.",
            file=sys.stderr,
        )
        return 1
    repo = _resolve_installed_repo_root()
    script = repo / (win_rel if _is_windows() else linux_rel)
    return _exec_temp_script(script, list(args or []), label=label, replace_process=replace_process)


def cmd_self_update(cfg: dict[str, Any], args: list[str] | None = None, *, replace_process: bool = True) -> int:
    """Update passmyworld-cli cleanly using the bundled updater script."""
    return _run_maintenance_script(
        cfg,
        label="update",
        action_gerund="updating",
        win_rel="update.bat",
        linux_rel="update.sh",
        args=args,
        replace_process=replace_process,
    )


def cmd_self_uninstall(cfg: dict[str, Any], args: list[str] | None = None, *, replace_process: bool = True) -> int:
    """Safely uninstall passmyworld-cli while keeping worlds/backups unless explicitly deleted."""
    return _run_maintenance_script(
        cfg,
        label="uninstall",
        action_gerund="uninstalling",
        win_rel="windows/uninstall-mch-manager.bat",
        linux_rel="linux/uninstall-mch-manager.sh",
        args=args,
        replace_process=replace_process,
    )


MENU_EXIT_SHELL = 20


def _menu_snapshot(cfg: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Load fresh config, ownership, and fast runtime status for the interactive menu."""
    c = _cli()
    cur_cfg = c.load_cluster_config()
    if cur_cfg.get("server_dir"):
        cur_cfg = dict(cur_cfg)
    own = c.load_ownership(cur_cfg)
    rt = c.inspect_minecraft_runtime(
        cur_cfg.get("server_dir", ""),
        server_jar=cur_cfg.get("server_jar", "fabric-server-launch.jar"),
        tmux_session=cur_cfg.get("tmux_session", "mc-cardboard"),
        mc_port=int(cur_cfg.get("mc_port", 25565)),
    )
    return cur_cfg, own, rt


def _build_menu_options(cur_cfg: dict[str, Any], own: dict[str, Any], rt: dict[str, Any]) -> tuple[str, list[tuple[str, str, str]]]:
    """Build state-specific launcher options for running, paused, or stopped servers."""
    is_running = bool(rt.get("running"))
    is_paused = (not is_running) and str(own.get("mc_state") or "") == "paused"

    if is_running:
        opts: list[tuple[str, str, str]] = [
            ("pause", "Pause Server (15m)", "Stop Minecraft only; keep services on for 15 min"),
            ("pause_force", "Pause Server (--force)", "Stop Minecraft; keep services on without timeout"),
            ("off", "Stop Server (Off)", "Full shutdown, backup prompt & Cloud sync"),
            ("restart", "Restart Server", "Restart Minecraft preserving active services"),
            ("console", "Open Console", "View live Minecraft logs & run commands"),
            ("status", "Full Status", "Ports, Cloud lock, DuckDNS & peer details"),
            ("switch_profile", "Switch Profile", "Change active server profile"),
            ("shell", "Open CLI Shell", "Drop to command prompt / bash in this window"),
            ("quit", "Quit", "Close PassMyWorld launcher"),
        ]
        return "running", opts

    if is_paused:
        opts = [
            ("resume", "Resume Server", "Restart Minecraft reusing kept services"),
            ("backup", "Backup World", "Create verified Diff or Full backup safely"),
            ("restore", "Restore Backup", "Restore Full, Diff, or Delta backup"),
            ("off", "Stop Server (Off)", "Stop remaining services, backup prompt & Cloud sync"),
        ]
        if not own.get("paused_force"):
            opts.append(("pause_force", "Upgrade Pause (--force)", "Disable 15m auto-cleanup timer"))
        opts.extend([
            ("status_watch", "Live Pause Status", "Full status with live countdown view"),
            ("switch_profile", "Switch Profile", "Change active server profile"),
            ("shell", "Open CLI Shell", "Drop to command prompt / bash in this window"),
            ("quit", "Quit", "Close PassMyWorld launcher"),
        ])
        return "paused", opts

    opts = [
        ("on", "Start Server", "Launch Local or Crossplay hosting"),
        ("handover", "Handover / Sync Peer", "Pull latest world from online host & take turn"),
        ("status", "Full Status", "Ports, Cloud lock, DuckDNS & peer details"),
        ("backup", "Backup World", "Create verified Diff or Full backup"),
        ("restore", "Restore Backup", "Restore Full, Diff, or Delta backup"),
        ("switch_profile", "Switch Profile", "Change active server profile"),
        ("tools", "Cluster & Tools", "Setup, Domain, Peers, Cloud cleanup, Update"),
        ("shell", "Open CLI Shell", "Drop to command prompt / bash in this window"),
        ("quit", "Quit", "Close PassMyWorld launcher"),
    ]
    return "stopped", opts


def _pause_before_menu() -> None:
    c = _cli()
    if c.sys.stdin.isatty():
        try:
            input("\nPress Enter to return to PassMyWorld menu...")
        except EOFError:
            pass
        if c.ui_is_live():
            c.sys.stdout.write("\x1b[2J\x1b[H")
            c.sys.stdout.flush()


def _menu_pick_profile(cur_cfg: dict[str, Any]) -> bool:
    c = _cli()
    profs = c.list_server_profiles()
    if len(profs) <= 1:
        c.cmd_servers()
        return True
    opts = []
    cur_slug = str(cur_cfg.get("profile_name") or "").strip().lower()
    for p in profs:
        slug = str(p["profile"])
        pcfg = p.get("config") or {}
        cid = str(pcfg.get("cluster_id") or "-")
        active_mark = " (active)" if p.get("active") else ""
        opts.append((slug, f"{slug}{active_mark}", f"cluster={cid} · port={pcfg.get('mc_port', 25565)}"))
    opts.append(("__back__", "Back", "Return to main menu"))
    picked = c.prompt_menu_tui("PASSMYWORLD • SWITCH PROFILE", opts, default_key=cur_slug, allow_back=True)
    if picked and picked != "__back__":
        rc_u = c.cmd_use([picked])
        if rc_u == 0 and "MC_SERVER_PROFILE" in os.environ:
            os.environ["MC_SERVER_PROFILE"] = picked
        return True
    return False


def _menu_prompt_line(prompt: str) -> str | None:
    try:
        return input(prompt).strip()
    except (KeyboardInterrupt, EOFError):
        return None


def _menu_run_advanced(cur_cfg: dict[str, Any], nav_state: dict[str, str] | None = None) -> None:
    """Sub-menu for cluster/peer admin, folder re-link, agent control, and leave actions."""
    c = _cli()
    nav = nav_state if nav_state is not None else {}
    while True:
        cur_cfg = c.load_cluster_config()
        is_owner = c.is_cluster_owner(cur_cfg)
        is_admin = c.is_cluster_admin(cur_cfg)
        can_invite = c.has_cluster_perm(cur_cfg, "can_invite")
        opts = []
        if can_invite:
            opts.append(
                ("invite", "Invite Friend (Pair)", "Generate invite token or add a peer (pair-init / peer-add)"),
            )
        if is_admin:
            opts.append(
                ("manage_perms", "Manage Permissions", "Configure permissions of admins & members (owner) or members (admin)"),
            )
        if is_owner:
            opts.extend([
                ("manage_admins", "Manage Admins", "Promote or demote co-host admins (owner only)"),
                ("transfer_owner", "Transfer Cluster Owner", "Shift main cluster ownership to another host"),
                ("history", "Cluster History", "View full cluster & cloud activity log (owner only)"),
            ])
        opts.extend([
            ("sync_push", "Sync Push to Cloud", "Force upload current world snapshot (sync-push)"),
            ("set_path", "Set Server Folder", "Change or relink server folder path (set-path)"),
            ("agent", "Host Agent Control", "Check, start, or stop background agent (agent)"),
        ])
        if is_admin:
            opts.extend([
                ("kick_peer", "Kick / Remove Peer", "Disconnect & remove a member (kick / peer-remove)"),
                ("rotate_secret", "Rotate Cluster Secret", "Regenerate auth secret after a kick (rotate-secret)"),
            ])
        opts.extend([
            ("server_remove", "Remove Server Profile", "Delete a saved profile (server-remove)"),
            ("leave", "Leave Cluster", "Unlink this PC from shared cluster (leave)"),
            ("__back__", "Back", "Return to Cluster & Tools"),
        ])
        title = "PASSMYWORLD • ADVANCED & ADMIN" if is_admin else "PASSMYWORLD • HOST & MEMBER TOOLS"
        choice = c.prompt_menu_tui(
            title,
            opts,
            default_key=nav.get("adv", ""),
            allow_back=True,
        )
        if not choice or choice == "__back__":
            return
        nav["adv"] = choice

        if choice == "invite":
            pick_inv = c.prompt_menu_tui(
                "PASSMYWORLD • INVITE / ADD PEER",
                [
                    ("universal", "Generate Universal Invite Token", "Creates shareable token for a friend (pair-init --invite)"),
                    ("manual", "Add Peer Manually", "Add known friend by Node ID & Tailscale IP (peer-add)"),
                    ("__back__", "Back", "Cancel"),
                ],
                default_key=nav.get("invite", ""),
                allow_back=True,
            )
            if not pick_inv or pick_inv == "__back__":
                continue
            nav["invite"] = pick_inv
            if pick_inv == "universal":
                c.main(["pair-init", "--invite", "--append"])
                _pause_before_menu()
            else:
                if c.sys.stdin.isatty():
                    pid = _menu_prompt_line("\nFriend Node ID (e.g. alex-win11, Enter to cancel): ")
                    if pid:
                        pname = _menu_prompt_line(f"Friend Display Name [{pid}]: ") or pid
                        pip = _menu_prompt_line("Friend Tailscale/LAN IP (e.g. 100.x.y.z, Enter to cancel): ") or ""
                        if not pip:
                            print("Cancelled (peer IP/endpoint is required).")
                        else:
                            c.main(["peer-add", "--id", pid, "--name", pname, "--ip", pip])
                _pause_before_menu()
            continue

        if choice == "manage_perms":
            owner_id = c.effective_cluster_owner(cur_cfg)
            admins = c.normalize_admins_list(cur_cfg.get("admins"))
            my_id = str(cur_cfg.get("node_id") or "")
            peers = dict(cur_cfg.get("peers") or {})
            targets = [
                pid for pid in sorted(peers.keys())
                if pid != owner_id and (is_owner or pid not in admins)
            ]
            if not targets:
                print("\n[INFO] No configurable non-admin members found.")
                _pause_before_menu()
                continue
            p_opts: list[tuple[str, str, str]] = []
            for pid in targets:
                pinfo = peers.get(pid) if isinstance(peers.get(pid), dict) else {}
                pname = str((pinfo or {}).get("name") or pid)
                rtag = "Admin" if pid in admins else "Member"
                eff = c.get_member_permissions(cur_cfg, pid)
                summary = ", ".join(k.replace("can_", "") for k, v in eff.items() if v) or "none"
                p_opts.append((pid, f"{pname} ({pid}) [{rtag}]", f"Enabled: {summary}"))
            p_opts.append(("__back__", "Back", "Cancel"))
            target_pid = c.prompt_menu_tui("PASSMYWORLD • SELECT MEMBER", p_opts, allow_back=True)
            if not target_pid or target_pid == "__back__":
                continue
            target_role = "Admin" if target_pid in admins else "Member"
            status_note = "Select any permission and press Enter to toggle."
            while True:
                cur_cfg = c.load_cluster_config()
                eff = c.get_member_permissions(cur_cfg, target_pid)
                perm_opts: list[tuple[str, str, str]] = []
                for pk, label in c.MEMBER_PERM_LABELS.items():
                    val = bool(eff.get(pk, False))
                    perm_opts.append((pk, f"[{'ON ' if val else 'OFF'}] {label}", f"Toggle {pk}"))
                perm_opts.append(("__back__", "Done", "Return"))
                picked_p = c.prompt_menu_tui(
                    f"PASSMYWORLD • PERMS ({target_pid})",
                    perm_opts,
                    header_fn=lambda p=target_pid, r=target_role, s=status_note: [
                        f"  Member: {p} ({r})",
                        f"  Status: {s}",
                    ],
                    allow_back=True,
                )
                if not picked_p or picked_p == "__back__":
                    break
                next_val = "off" if eff.get(picked_p, False) else "on"
                cap_out, cap_err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(cap_out), contextlib.redirect_stderr(cap_err):
                    rc_p = c.main(["perms", "set", target_pid, f"{picked_p}={next_val}"])
                if rc_p == 0:
                    status_note = f"Saved: {picked_p} = {next_val.upper()}"
                else:
                    err_txt = (cap_err.getvalue() or cap_out.getvalue() or "Permission update failed").strip().splitlines()[-1]
                    status_note = f"Failed: {err_txt}"
            continue

        if choice == "manage_admins":
            admins = c.normalize_admins_list(cur_cfg.get("admins"))
            owner_id = c.effective_cluster_owner(cur_cfg)
            my_id = str(cur_cfg.get("node_id") or "")
            peers = dict(cur_cfg.get("peers") or {})
            member_ids = sorted({x for x in ([owner_id, my_id] + list(peers.keys()) + admins) if x})
            if not member_ids:
                print("\n[INFO] No cluster members found.")
                _pause_before_menu()
                continue
            m_opts: list[tuple[str, str, str]] = []
            for mid in member_ids:
                pinfo = peers.get(mid) if isinstance(peers.get(mid), dict) else {}
                mname = str((pinfo or {}).get("name") or ((cur_cfg.get("node_name") or cur_cfg.get("display_name") or mid) if mid == my_id else mid))
                is_own = bool(owner_id and mid == owner_id)
                is_adm = mid in admins
                role_tag = "Owner" if is_own else ("Admin" if is_adm else "Member")
                you_tag = " (you)" if mid == my_id else ""
                action_hint = "Main Owner (use Transfer Owner)" if is_own else ("Demote from Admin" if is_adm else "Promote to Admin")
                m_opts.append((mid, f"{mname}{you_tag} [{role_tag}]", action_hint))
            m_opts.append(("__back__", "Back", "Cancel"))
            target_mid = c.prompt_menu_tui("PASSMYWORLD • MANAGE ADMINS", m_opts, allow_back=True)
            if not target_mid or target_mid == "__back__":
                continue
            if owner_id and target_mid == owner_id:
                print("\n[WARN] Cannot demote the Cluster Owner. Use Transfer Cluster Owner first.")
                _pause_before_menu()
                continue
            if target_mid in admins:
                if len(admins) <= 1:
                    print("\n[WARN] Cannot demote the last remaining cluster admin.")
                    _pause_before_menu()
                    continue
                c.main(["admin", "remove", target_mid])
            else:
                c.main(["admin", "add", target_mid])
            _pause_before_menu()
            continue

        if choice == "transfer_owner":
            peers = dict(cur_cfg.get("peers") or {})
            if not peers:
                print("\n[INFO] No peers configured to transfer ownership to.")
                _pause_before_menu()
                continue
            o_opts: list[tuple[str, str, str]] = []
            for pid in sorted(peers.keys()):
                pinfo = peers.get(pid) if isinstance(peers.get(pid), dict) else {}
                pname = str((pinfo or {}).get("name") or pid)
                o_opts.append((pid, f"{pname} ({pid})", "Make main Cluster Owner"))
            o_opts.append(("__back__", "Back", "Cancel"))
            target_oid = c.prompt_menu_tui("PASSMYWORLD • TRANSFER CLUSTER OWNER", o_opts, allow_back=True)
            if not target_oid or target_oid == "__back__":
                continue
            if c.sys.stdin.isatty():
                ans = _menu_prompt_line(f"\nTransfer main Cluster Owner to '{target_oid}'? Type TRANSFER to confirm: ")
                if ans != "TRANSFER":
                    print("Cancelled.")
                    _pause_before_menu()
                    continue
            c.main(["owner", "transfer", target_oid])
            _pause_before_menu()
            continue

        if choice == "history":
            c.main(["history"])
            _pause_before_menu()
            continue

        if choice == "sync_push":
            c.main(["sync-push"])
            _pause_before_menu()
            continue

        if choice == "set_path":
            print(f"\nCurrent server folder: {cur_cfg.get('server_dir') or '(not configured)'}")
            if c.sys.stdin.isatty():
                new_path = _menu_prompt_line("Enter new server folder path (or Enter to cancel): ")
                if new_path:
                    c.main(["set-path", new_path])
                    _pause_before_menu()
            continue

        if choice == "agent":
            act = c.prompt_menu_tui(
                "PASSMYWORLD • HOST AGENT",
                [
                    ("status", "Agent Status", f"Check if local agent is listening on port {cur_cfg.get('agent_port', 7842)}"),
                    ("start", "Start Agent", "Start background MC Host Agent service"),
                    ("stop", "Stop Agent", "Stop background MC Host Agent service"),
                    ("__back__", "Back", "Cancel"),
                ],
                default_key=nav.get("agent", ""),
                allow_back=True,
            )
            if not act or act == "__back__":
                continue
            nav["agent"] = act
            c.main(["agent", act])
            _pause_before_menu()
            continue

        if choice == "kick_peer":
            peers = dict(cur_cfg.get("peers") or {})
            if not peers:
                print("\n[INFO] No peers configured in this cluster.")
                _pause_before_menu()
                continue
            peer_opts: list[tuple[str, str, str]] = []
            for pid in sorted(peers.keys()):
                pinfo = peers[pid] if isinstance(peers[pid], dict) else {}
                pname = str(pinfo.get("name") or pid)
                eps = ", ".join(pinfo.get("endpoints") or []) or str(pinfo.get("tailscale_ip") or "-")
                peer_opts.append((pid, f"{pname} ({pid})", eps))
            peer_opts.append(("__back__", "Back", "Cancel"))
            target_pid = c.prompt_menu_tui("PASSMYWORLD • SELECT PEER", peer_opts, allow_back=True)
            if not target_pid or target_pid == "__back__":
                continue
            mode_k = c.prompt_menu_tui(
                f"PASSMYWORLD • REMOVE {target_pid}",
                [
                    ("kick", f"Kick '{target_pid}' (Recommended)", "Revoke access, remove peer & rotate secret"),
                    ("remove", f"Remove '{target_pid}' locally only", "Remove peer entry without rotating secret"),
                    ("__back__", "Back", "Cancel"),
                ],
                allow_back=True,
            )
            if not mode_k or mode_k == "__back__":
                continue
            if mode_k == "kick":
                if c.sys.stdin.isatty():
                    ans = _menu_prompt_line(f"\nKick '{target_pid}' and rotate cluster secret? [y/N]: ")
                    if (ans or "").lower() not in ("y", "yes"):
                        continue
                c.main(["kick", target_pid])
            else:
                c.main(["peer-remove", target_pid])
            _pause_before_menu()
            continue

        if choice == "rotate_secret":
            if c.sys.stdin.isatty():
                ans = _menu_prompt_line("\nRotate cluster_secret now? Old invite links will stop working [y/N]: ")
                if (ans or "").lower() not in ("y", "yes"):
                    continue
            c.main(["rotate-secret"])
            _pause_before_menu()
            continue

        if choice == "server_remove":
            profs = c.list_server_profiles()
            if not profs:
                print("\n[INFO] No saved server profiles found.")
                _pause_before_menu()
                continue
            prof_opts: list[tuple[str, str, str]] = []
            for p in profs:
                slug = str(p["profile"])
                pcfg = p.get("config") or {}
                cid = str(pcfg.get("cluster_id") or "-")
                active_mark = " (active)" if p.get("active") else ""
                prof_opts.append((slug, f"{slug}{active_mark}", f"cluster={cid} · port={pcfg.get('mc_port', 25565)}"))
            prof_opts.append(("__back__", "Back", "Cancel"))
            target_prof = c.prompt_menu_tui("PASSMYWORLD • REMOVE PROFILE", prof_opts, allow_back=True)
            if not target_prof or target_prof == "__back__":
                continue
            if c.sys.stdin.isatty():
                confirm = _menu_prompt_line(f"\nType profile name '{target_prof}' to remove (world files stay safe): ")
                if confirm != target_prof:
                    print("Cancelled.")
                    _pause_before_menu()
                    continue
            c.main(["server-remove", target_prof])
            _pause_before_menu()
            continue

        if choice == "leave":
            cid = str(cur_cfg.get("cluster_id") or "default")
            if c.sys.stdin.isatty():
                confirm = _menu_prompt_line(f"\nLeave cluster '{cid}' on this PC? Type LEAVE to confirm (or Enter to cancel): ")
                if confirm != "LEAVE":
                    continue
            c.main(["leave"])
            _pause_before_menu()
            continue


def _menu_run_wake_idle(cur_cfg: dict[str, Any], nav_state: dict[str, str] | None = None) -> None:
    """Interactive sub-menu for Wake-on-Join, auto-connect, notify, and Idle Auto-Off."""
    from utils.wake_proxy import clamp_idle_minutes, normalize_wake_mode, normalize_wake_providers, relay_ssh_config_warning

    c = _cli()
    nav = nav_state if nav_state is not None else {}
    status_note = ""
    while True:
        cur_cfg = c.load_cluster_config()
        w_en = bool(cur_cfg.get("wake_on_join", False))
        w_mode = normalize_wake_mode(cur_cfg.get("wake_mode"))
        w_provs = normalize_wake_providers(cur_cfg.get("wake_providers"))
        w_ac = bool(cur_cfg.get("wake_auto_connect", True))
        w_nf = bool(cur_cfg.get("wake_notify", True))
        i_en = bool(cur_cfg.get("idle_shutdown_enabled", True))
        i_min = clamp_idle_minutes(cur_cfg.get("idle_shutdown_minutes"))
        mc_port = int(cur_cfg.get("mc_port") or 25565)

        def _hdr(note: str = status_note, port: int = mc_port, on: bool = w_en) -> list[str]:
            rows = [f"  Address: localhost:{port}   |   Wake: {'ON' if on else 'OFF'}"]
            if note:
                rows.append(f"  {note}")
            return rows

        prov_desc = (
            "Choose hosting providers for crossplay auto-start"
            if w_mode == "crossplay"
            else "Used when Wake Mode is set to 'crossplay'"
        )
        opts = [
            ("toggle_wake", f"Wake-on-Join: [{'ON' if w_en else 'OFF'}]", "Auto-start when joining localhost:<port> in Minecraft"),
            ("toggle_mode", f"Wake Mode: [{w_mode}]", "Switch between 'local' and 'crossplay' auto-start"),
            ("wake_providers", f"Wake Providers: [{', '.join(w_provs)}]", prov_desc),
            ("toggle_ac", f"Auto-Connect to Friend: [{'ON' if w_ac else 'OFF'}]", "Relay TCP + UDP Voice Chat to an active friend host"),
            ("toggle_notify", f"Ready Notification: [{'ON' if w_nf else 'OFF'}]", "Show desktop popup when wake-started server is online"),
            ("idle_cfg", f"Idle Auto-Off: [{f'ON ({i_min}m)' if i_en else 'OFF'}]", "Auto-stop when 0 players are online"),
            ("__back__", "Back", "Return to Cluster & Tools"),
        ]
        pick = c.prompt_menu_tui(
            "PASSMYWORLD • WAKE & AUTO-OFF",
            opts,
            header_fn=_hdr,
            default_key=nav.get("wake_idle", ""),
            allow_back=True,
        )
        if not pick or pick == "__back__":
            return
        nav["wake_idle"] = pick
        sync_wake = False
        if pick == "toggle_wake":
            cur_cfg["wake_on_join"] = not w_en
            c.save_cluster_config(cur_cfg)
            sync_wake = True
            status_note = f"Saved: Wake-on-Join {'ON' if cur_cfg['wake_on_join'] else 'OFF'}"
        elif pick == "toggle_mode":
            cur_cfg["wake_mode"] = "crossplay" if w_mode == "local" else "local"
            c.save_cluster_config(cur_cfg)
            status_note = f"Saved: Wake Mode = {cur_cfg['wake_mode']}"
        elif pick == "wake_providers":
            picked_p = _prompt_providers(default_providers=tuple(w_provs))
            if picked_p:
                norm_p = normalize_wake_providers(picked_p)
                cur_cfg["wake_providers"] = norm_p
                c.save_cluster_config(cur_cfg)
                if w_mode == "crossplay":
                    status_note = f"Saved: Wake Providers = {', '.join(norm_p)}"
                else:
                    status_note = f"Saved: Wake Providers = {', '.join(norm_p)} (switch Wake Mode to crossplay to use)"
                if "azure" in norm_p:
                    az_warn = relay_ssh_config_warning(cur_cfg)
                    if az_warn:
                        status_note += f" | WARN: {az_warn}"
        elif pick == "toggle_ac":
            cur_cfg["wake_auto_connect"] = not w_ac
            c.save_cluster_config(cur_cfg)
            status_note = f"Saved: Auto-Connect {'ON' if cur_cfg['wake_auto_connect'] else 'OFF'}"
        elif pick == "toggle_notify":
            cur_cfg["wake_notify"] = not w_nf
            c.save_cluster_config(cur_cfg)
            status_note = f"Saved: Ready Notification {'ON' if cur_cfg['wake_notify'] else 'OFF'}"
        elif pick == "idle_cfg":
            i_pick = c.prompt_menu_tui(
                "PASSMYWORLD • IDLE AUTO-OFF",
                [
                    ("5", "5 minutes (Default)", "Auto-stop after 5m with 0 players"),
                    ("10", "10 minutes", "Auto-stop after 10m with 0 players"),
                    ("15", "15 minutes", "Auto-stop after 15m with 0 players"),
                    ("30", "30 minutes", "Auto-stop after 30m with 0 players"),
                    ("custom", "Custom minutes...", "Enter any duration (1-1440 min)"),
                    ("off", "Disable Idle Auto-Off", "Keep server running even when empty"),
                    ("__back__", "Back", "Cancel"),
                ],
                default_key=("off" if not i_en else str(i_min)),
                allow_back=True,
            )
            if i_pick == "off":
                cur_cfg["idle_shutdown_enabled"] = False
                c.save_cluster_config(cur_cfg)
                status_note = "Saved: Idle Auto-Off DISABLED"
            elif i_pick == "custom":
                if c.sys.stdin.isatty():
                    raw_m = _menu_prompt_line("Minutes before auto-stop (1-1440, Enter to cancel): ")
                    if raw_m and raw_m.isdigit():
                        cur_cfg["idle_shutdown_enabled"] = True
                        cur_cfg["idle_shutdown_minutes"] = clamp_idle_minutes(raw_m)
                        c.save_cluster_config(cur_cfg)
                        status_note = f"Saved: Idle Auto-Off = {cur_cfg['idle_shutdown_minutes']}m"
            elif i_pick and i_pick.isdigit():
                cur_cfg["idle_shutdown_enabled"] = True
                cur_cfg["idle_shutdown_minutes"] = clamp_idle_minutes(i_pick)
                c.save_cluster_config(cur_cfg)
                status_note = f"Saved: Idle Auto-Off = {cur_cfg['idle_shutdown_minutes']}m"

        if sync_wake and c._agent_alive(cur_cfg):
            try:
                c._local_post(cur_cfg, "/v1/local/wake/sync", {}, timeout=4.0)
            except Exception:
                pass


def _menu_run_tools(cur_cfg: dict[str, Any], nav_state: dict[str, str] | None = None) -> str:
    """Sub-menu for cluster & maintenance actions. Returns '', 'reloaded', or 'uninstalled'."""
    c = _cli()
    nav = nav_state if nav_state is not None else {}
    while True:
        cur_cfg = c.load_cluster_config()
        is_admin = c.is_cluster_admin(cur_cfg)
        opts = [
            ("update", "Update PassMyWorld", "Update CLI & agent cleanly (keeps worlds)"),
            ("setup", "Setup Wizard", "Configure new server or join with invite token"),
            ("domain", "DuckDNS Domain", "View or set constant tailscale/DDNS domain"),
            ("peers", "Cluster Peers", "Show configured peers & addresses"),
            ("wake_idle", "Wake & Auto-Off", "Auto-start on localhost join, auto-connect & idle stop"),
        ]
        if c.has_cluster_perm(cur_cfg, "can_cleanup"):
            opts.append(("cleanup", "Cloud Cleanup", "Prune old unreferenced Cloud snapshots"))
        if c.has_cluster_perm(cur_cfg, "can_recover"):
            opts.append(("recover", "Break-Glass Recover", "Take ownership if peer PC is confirmed OFF"))
        if is_admin:
            opts.append(("advanced", "Advanced / Admin", "Permissions, Admins, Owner, Invite/Kick, Sync Push, Agent, Leave"))
        else:
            opts.append(
                ("host_tools", "Host & Member Tools", "Sync Push, Set Path, Host Agent, Remove Profile, Leave"),
            )
        opts.extend([
            ("uninstall", "Uninstall Tool", "Remove PassMyWorld (worlds safe by default)"),
            ("__back__", "Back", "Return to main menu"),
        ])
        choice = c.prompt_menu_tui(
            "PASSMYWORLD • CLUSTER & TOOLS",
            opts,
            default_key=nav.get("tools", ""),
            allow_back=True,
        )
        if not choice or choice == "__back__":
            return ""
        nav["tools"] = choice
        if choice == "update":
            rc = c.cmd_self_update(cur_cfg, [], replace_process=False)
            _pause_before_menu()
            if rc == 0:
                return "reloaded"
        elif choice == "uninstall":
            rc = c.cmd_self_uninstall(cur_cfg, [], replace_process=False)
            if rc == 0:
                return "uninstalled"
            _pause_before_menu()
        elif choice in ("advanced", "host_tools"):
            _menu_run_advanced(cur_cfg, nav_state=nav)
        elif choice == "setup":
            from setup_wizard import run_setup_wizard
            run_setup_wizard(ensure_agent_cb=c.ensure_local_agent)
            _pause_before_menu()
        elif choice == "domain":
            dom = str(cur_cfg.get("duckdns_domain") or "").strip()
            print(f"\nCurrent DuckDNS domain: {dom or '(not configured)'}")
            if c.sys.stdin.isatty():
                sub_dom = _menu_prompt_line("Enter new <subdomain.duckdns.org> (or Enter to keep / 'off' to disable): ")
                if sub_dom is not None:
                    if sub_dom.lower() == "off":
                        cur_cfg["duckdns_domain"] = ""
                        cur_cfg["duckdns_token"] = ""
                        c.save_cluster_config(cur_cfg)
                        print("[ OK ] DuckDNS disabled.")
                    elif sub_dom:
                        tok = _menu_prompt_line("DuckDNS token: ") or ""
                        c.main(["domain", "set", sub_dom, tok])
            _pause_before_menu()
        elif choice == "peers":
            c.cmd_peers(cur_cfg)
            _pause_before_menu()
        elif choice == "wake_idle":
            _menu_run_wake_idle(cur_cfg, nav_state=nav)
        elif choice == "cleanup":
            from utils.cloud_sync import cleanup_cloud_storage
            ok_c, msg_c, _ = cleanup_cloud_storage(
                cur_cfg,
                keep_manifests=5,
                progress_cb=lambda pct, m: print(f"  [{pct:3d}%] {m}", flush=True),
            )
            print(f"[{' OK ' if ok_c else 'FAIL'}] {msg_c}")
            _pause_before_menu()
        elif choice == "recover":
            if c.sys.stdin.isatty():
                ans = _menu_prompt_line("\nConfirm previous host PC is COMPLETELY OFF? Type RECOVER to proceed: ")
                if ans == "RECOVER":
                    ok_r, msg_r, _ = c.recover_ownership(cur_cfg, confirm_peer_offline=True)
                    print(f"[{' OK ' if ok_r else 'FAIL'}] {msg_r}")
                else:
                    print("Cancelled.")
            _pause_before_menu()


def _reload_menu_process() -> int:
    c = _cli()
    cli_path = Path(c.__file__).resolve()
    cmd = [c.sys.executable, str(cli_path), "menu"]
    if _is_windows():
        return int(subprocess.call(cmd))
    os.execv(c.sys.executable, cmd)
    return 0


def cmd_menu(cfg: dict[str, Any]) -> int:
    """Interactive PassMyWorld launcher dashboard menu."""
    c = _cli()
    if not c.ui_is_live():
        print("[FAIL] 'mcserver menu' requires an interactive terminal.", file=sys.stderr)
        return 1

    last_choice = ""
    nav_state: dict[str, str] = {}
    while True:
        cur_cfg, own, rt = _menu_snapshot(cfg)
        state_kind, options = _build_menu_options(cur_cfg, own, rt)

        def _header_rows(cur_cfg: dict[str, Any] = cur_cfg, rt: dict[str, Any] = rt) -> list[str]:
            # Re-read lightweight ownership so paused countdown updates cleanly on poll ticks
            own_live = c.load_ownership(cur_cfg)
            prof_lbl = str(cur_cfg.get("profile_name") or cur_cfg.get("cluster_id") or "default")
            if rt.get("running"):
                st_str = "Running"
            elif str(own_live.get("mc_state") or "") == "paused":
                st_str = c.format_pause_summary(own_live)
            else:
                st_str = "Stopped"
            owner_lbl = str(own_live.get("owner_name") or own_live.get("owner_id") or cur_cfg.get("node_name") or "-")
            addrs = own_live.get("joining_addresses") or {}
            join_hint = str(
                addrs.get("duckdns")
                or addrs.get("playit")
                or addrs.get("tailscale")
                or addrs.get("azure")
                or (f"localhost:{cur_cfg.get('mc_port', 25565)}" if (rt.get("running") or str(own_live.get("mc_state") or "") == "paused") else "-")
            )
            return [
                f"  Profile: {prof_lbl} ({cur_cfg.get('cluster_id', '-')})   |   State: {st_str}",
                f"  Owner:   {owner_lbl}   |   Join: {join_hint}",
            ]

        choice = c.prompt_menu_tui(
            "PASSMYWORLD • SERVER MANAGER",
            options,
            header_fn=_header_rows,
            default_key=last_choice,
            poll_seconds=(1.0 if state_kind == "paused" else None),
        )
        if not choice or choice == "quit":
            return 0
        last_choice = choice

        if choice == "shell":
            return MENU_EXIT_SHELL
        try:
            if choice == "on":
                rc_on = c.cmd_win_on(cur_cfg, [])
                if rc_on != 130:
                    _pause_before_menu()
            elif choice == "pause":
                c.cmd_win_pause(cur_cfg, [])
                _pause_before_menu()
            elif choice == "pause_force":
                c.cmd_win_pause(cur_cfg, ["--force"])
                _pause_before_menu()
            elif choice == "resume":
                c.cmd_win_resume(cur_cfg, [])
                _pause_before_menu()
            elif choice == "off":
                c.cmd_win_off(cur_cfg)
                _pause_before_menu()
            elif choice == "restart":
                c.cmd_restart(cur_cfg)
                _pause_before_menu()
            elif choice == "console":
                c.cmd_win_console(cur_cfg)
                _pause_before_menu()
            elif choice == "status":
                c.cmd_status(cur_cfg, brief=False, watch=False)
                _pause_before_menu()
            elif choice == "status_watch":
                c.cmd_status(cur_cfg, brief=False, watch=True)
                _pause_before_menu()
            elif choice == "handover":
                if cur_cfg.get("enabled") and not c.has_cluster_perm(cur_cfg, "can_host"):
                    print("[FAIL] Hosting permission ('can_host') is disabled for this member.")
                    _pause_before_menu()
                    continue
                ok_h, msg_h, _ = c.run_handover_and_sync_cloud(
                    cur_cfg,
                    progress_cb=lambda pct, m: print(f"  [{pct:3d}%] {m}", flush=True),
                )
                print(f"[{' OK ' if ok_h else 'FAIL'}] {msg_h}")
                _pause_before_menu()
            elif choice == "backup":
                if cur_cfg.get("enabled") and not c.has_cluster_perm(cur_cfg, "can_backup"):
                    print("[FAIL] Backup permission ('can_backup') is disabled for this member.")
                    _pause_before_menu()
                    continue
                b_pick = c.prompt_menu_tui(
                    "PASSMYWORLD • BACKUP TYPE",
                    [
                        ("diff", "Changes-Only Backup", "Fast incremental snapshot since last Full backup"),
                        ("full", "Full Backup (all)", "Complete server archive"),
                        ("__back__", "Back", "Cancel"),
                    ],
                    allow_back=True,
                )
                if b_pick in ("diff", "full"):
                    c.cmd_win_backup(cur_cfg, ["all"] if b_pick == "full" else [])
                    _pause_before_menu()
            elif choice == "restore":
                c.cmd_win_restore(cur_cfg, [])
                _pause_before_menu()
            elif choice == "switch_profile":
                if _menu_pick_profile(cur_cfg):
                    cfg = c.load_cluster_config()
                    _pause_before_menu()
            elif choice == "tools":
                res_t = _menu_run_tools(cur_cfg, nav_state=nav_state)
                if res_t == "uninstalled":
                    return 0
                if res_t == "reloaded":
                    return _reload_menu_process()
        except (KeyboardInterrupt, EOFError):
            print("\n[INFO] Cancelled.")
            _pause_before_menu()

