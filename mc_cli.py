#!/usr/bin/env python3
"""Unified cross-platform CLI & server manager for passmyworld-cli."""
from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent)) if str(Path(__file__).resolve().parent) not in sys.path else None

# Ensure command modules resolve `mc_cli` even when invoked directly as `__main__`.
sys.modules.setdefault("mc_cli", sys.modules[__name__])

try:
    import requests
except ImportError:
    requests = None

from utils import backup_manager
from utils.cli_cluster import (
    _check_peer_active_operations,
    _format_op_elapsed,
    _set_local_operation,
    cmd_post_start,
    cmd_post_stop,
    cmd_pre_resume,
    cmd_pre_start,
    cmd_sync_push,
    run_handover_and_sync_cloud,
)
from utils.cli_lifecycle import (
    _build_console_child_cmd,
    _normalize_providers,
    _open_console_window,
    _print_addresses,
    _prompt_mode_and_providers,
    _prompt_providers,
    _rollback_failed_cloud_start,
    _stop_systemd_playit_if_needed,
    cmd_launch_check,
    cmd_menu,
    cmd_restart,
    cmd_self_uninstall,
    cmd_self_update,
    cmd_win_backup,
    cmd_win_console,
    cmd_win_off,
    cmd_win_on,
    cmd_win_pause,
    cmd_win_restore,
    cmd_win_resume,
)
from utils.cli_pairing import (
    _detect_local_endpoints,
    _post_signed_to_peer,
    cmd_admin,
    cmd_history,
    cmd_kick,
    cmd_leave,
    cmd_owner,
    cmd_pair_init,
    cmd_pair_join,
    cmd_peer_add,
    cmd_peer_remove,
    cmd_peers,
    cmd_perms,
    cmd_rotate_secret,
    cmd_trust_key,
)
from utils.cli_status import (
    _agent_alive_dir,
    _get_playit_live_status,
    _profile_running,
    cmd_server_remove,
    cmd_servers,
    cmd_status,
    cmd_use,
)
from utils.cloud_sync import (
    abort_cloud_start,
    acquire_cloud_lock,
    cleanup_cloud_storage,
    cloud_configured,
    fetch_cloud_capabilities,
    fetch_cloud_state,
    is_presign_mode,
    mark_cloud_stopped,
    mark_cloud_synced,
    pin_cloud_manifest,
    pull_server_from_cloud,
    push_server_to_cloud,
    redact_cloud_secrets,
    register_cloud_peer,
    release_cloud_reservation,
    remove_cloud_peer,
    request_presigned_urls,
    reserve_cloud_start,
    set_cloud_admins,
    set_cloud_owner,
    set_cloud_permissions,
)
from utils.cluster_state import (
    CorruptStateError,
    DEFAULT_MEMBER_PERMS,
    LOCAL_TOKEN_HEADER,
    MEMBER_PERM_LABELS,
    _slugify_profile,
    allocate_next_agent_port,
    allocate_next_mc_port,
    allocate_next_vc_port,
    append_history,
    apply_moved_server_dir,
    cluster_mutex,
    default_smp_root,
    effective_cluster_owner,
    ensure_node_keypair,
    ensure_server_marker,
    evaluate_local_start_safety,
    find_conflicting_server_profile,
    find_moved_server_dir,
    find_profile,
    validate_target_server_dir,
    generate_cluster_secret,
    generate_default_node_id,
    get_active_profile_name,
    get_cluster_state_dir,
    get_member_permissions,
    get_or_create_local_token,
    has_cluster_perm,
    is_cluster_admin,
    is_cluster_owner,
    is_console_allowed,
    list_server_profiles,
    load_cluster_config,
    load_node_keypair_if_exists,
    load_ownership,
    merge_remote_peers,
    normalize_admins_list,
    normalize_member_permissions,
    migrate_legacy_root_profile,
    peer_endpoints,
    profiles_root_dir,
    query_peer_status,
    query_peers_parallel,
    remove_server_profile,
    save_cluster_config,
    save_ownership,
    select_server_profile,
    set_active_profile_name,
    suggest_unique_smp_root,
    sign_cluster_headers,
    sign_worker_headers,
    sync_local_server_port_files,
    verify_cluster_ed25519,
)
from utils.handover import abort_stuck_handover, perform_handover_to_me, recover_ownership
from utils.process_guard import inspect_minecraft_runtime, is_port_listening_tcp
from utils.providers_win import (
    _query_systemd_playit_address,
    _systemd_playit_active,
    collect_tailscale_info,
    get_lan_ipv4,
    has_systemd_playit,
    normalize_duckdns_domain,
    other_profiles_using_playit,
)
from utils.tui import (
    BOLD,
    CYAN,
    DIM,
    GREEN,
    RESET,
    box_lines,
    detect_mc_log_stage,
    enable_terminal_vt,
    format_pause_summary,
    format_status_row,
    print_help_box,
    print_startup_summary,
    print_status_box,
    prompt_menu_tui,
    prompt_mode_tui,
    prompt_providers_tui,
    resolve_active_host_info,
    run_with_live_box,
    run_with_progress_box,
    set_terminal_title,
    ui_is_live,
)


def _agent_base_url(cfg: dict[str, Any]) -> str:
    port = int(cfg.get("agent_port") or 7842)
    if not (1 <= port <= 65535):
        raise ValueError(f"Invalid agent_port: {port}")
    return f"http://127.0.0.1:{port}"


def _ping_agent(port: int) -> tuple[bool, dict[str, Any]]:
    if requests is None:
        return is_port_listening_tcp(int(port or 7842)), {}
    for attempt_timeout in (2.5, 2.5):
        try:
            r = requests.get(f"http://127.0.0.1:{int(port or 7842)}/v1/cluster/ping", timeout=attempt_timeout)
            if r.status_code == 200:
                try:
                    data = r.json()
                    return True, (data if isinstance(data, dict) else {})
                except Exception:
                    return True, {}
        except Exception:
            pass
    return False, {}


def _agent_alive(cfg: dict[str, Any]) -> bool:
    port = int(cfg.get("agent_port") or 7842)
    up, data = _ping_agent(port)
    if not up:
        return False
    ping_dir = str(data.get("state_dir") or "").strip()
    if ping_dir:
        try:
            if Path(ping_dir).resolve() != get_cluster_state_dir().resolve():
                return False
        except OSError:
            pass
    return True


def ensure_local_agent(cfg: dict[str, Any]) -> tuple[bool, str]:
    if os.environ.get("MC_SKIP_ENSURE_AGENT") == "1":
        return True, "Skipped"
    if _agent_alive(cfg):
        return True, "Agent running"
    repo_root = Path(__file__).resolve().parent
    agent_script = repo_root / "mc_agent.py"
    if not agent_script.is_file():
        return False, f"mc_agent.py not found at {agent_script}"

    # If a DIFFERENT profile's agent already holds this port on loopback, bump this profile cleanly
    cur_port = int(cfg.get("agent_port") or 7842)
    up_other, data_other = _ping_agent(cur_port)
    if up_other:
        other_dir = str(data_other.get("state_dir") or "").strip()
        if other_dir:
            try:
                if Path(other_dir).resolve() != get_cluster_state_dir().resolve():
                    new_port = allocate_next_agent_port(cur_port + 1)
                    cfg["agent_port"] = new_port
                    save_cluster_config(cfg)
                    cur_port = new_port
            except OSError:
                pass

    log_dir = Path(cfg["backups_dir"]).parent
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / "mc-agent.log"

    creationflags = 0
    if os.name == "nt":
        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)

    py_exe = sys.executable
    if os.name == "nt" and py_exe.lower().endswith("python.exe"):
        pw = Path(py_exe).with_name("pythonw.exe")
        if pw.is_file():
            py_exe = str(pw)

    agent_env = os.environ.copy()
    agent_env["MC_CLUSTER_STATE_DIR"] = str(get_cluster_state_dir().resolve())
    agent_env["MC_AGENT_PORT"] = str(cur_port)
    agent_env.pop("MC_SERVER_PROFILE", None)

    with open(log_path, "a", encoding="utf-8") as fh:
        subprocess.Popen(
            [py_exe, str(agent_script)],
            cwd=str(repo_root),
            env=agent_env,
            stdout=fh,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            creationflags=creationflags,
            start_new_session=(os.name != "nt"),
        )
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if _agent_alive(cfg):
            return True, "Agent started"
        time.sleep(0.25)
    return False, f"Failed to start local agent (check {log_path})"


def _local_headers(token: str | None = None) -> dict[str, str]:
    return {LOCAL_TOKEN_HEADER: token or get_or_create_local_token()}


def _validate_local_api_path(path: str) -> str:
    p = str(path or "")
    if not p.startswith("/") or p.startswith("//") or "@" in p or "\r" in p or "\n" in p:
        raise ValueError(f"Invalid local agent API path: {p!r}")
    return p


def _wait_for_agent_stop(cfg: dict[str, Any], timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + max(0.2, float(timeout))
    while time.monotonic() < deadline:
        if not _agent_alive(cfg):
            return True
        time.sleep(0.1)
    return not _agent_alive(cfg)


def _local_get(cfg: dict[str, Any], path: str, timeout: float = 5.0, token: str | None = None) -> tuple[int, dict[str, Any]]:
    if requests is None:
        raise RuntimeError("Python 'requests' library is required")
    safe_path = _validate_local_api_path(path)
    with requests.Session() as sess:
        sess.trust_env = False
        r = sess.get(f"{_agent_base_url(cfg)}{safe_path}", headers=_local_headers(token), timeout=timeout, allow_redirects=False)
    try:
        data = r.json()
    except Exception:
        data = {"ok": False, "msg": (r.text or "")[:200]}
    return r.status_code, (data if isinstance(data, dict) else {"ok": False, "msg": "Malformed JSON response"})


def _local_post(
    cfg: dict[str, Any],
    path: str,
    body: dict[str, Any] | None = None,
    timeout: float = 30.0,
    token: str | None = None,
) -> tuple[int, dict[str, Any]]:
    if requests is None:
        raise RuntimeError("Python 'requests' library is required")
    safe_path = _validate_local_api_path(path)
    with requests.Session() as sess:
        sess.trust_env = False
        r = sess.post(f"{_agent_base_url(cfg)}{safe_path}", json=(body or {}), headers=_local_headers(token), timeout=timeout, allow_redirects=False)
    try:
        data = r.json()
    except Exception:
        data = {"ok": False, "msg": (r.text or "")[:200]}
    return r.status_code, (data if isinstance(data, dict) else {"ok": False, "msg": "Malformed JSON response"})


def print_win_help(cfg: dict[str, Any] | None = None) -> None:
    os_label = "Windows" if platform.system() == "Windows" else "Linux"
    allow_con = (cfg is None) or is_console_allowed(cfg)
    print_help_box(os_label, allow_console=allow_con)


def _extract_server_override(args: list[str]) -> tuple[str, list[str], str]:
    prof = ""
    cleaned: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            cleaned.extend(args[i:])
            break
        if a in ("--server", "--profile", "-s"):
            if i + 1 >= len(args) or not args[i + 1].strip():
                return "", [], f"Missing profile name after '{a}'."
            prof = args[i + 1].strip()
            i += 2
            continue
        if a.startswith("--server="):
            prof = a.split("=", 1)[1].strip()
            if not prof:
                return "", [], "Missing profile name after '--server='."
            i += 1
            continue
        if a.startswith("--profile="):
            prof = a.split("=", 1)[1].strip()
            if not prof:
                return "", [], "Missing profile name after '--profile='."
            i += 1
            continue
        cleaned.append(a)
        i += 1
    return prof, cleaned, ""


def main(argv: list[str] | None = None) -> int:
    enable_terminal_vt()
    raw_args = list(sys.argv[1:] if argv is None else argv)
    server_override, args, parse_err = _extract_server_override(raw_args)
    if parse_err:
        print(f"[FAIL] {parse_err}", file=sys.stderr)
        return 2
    prev_state_env = os.environ.get("MC_CLUSTER_STATE_DIR")
    prev_prof_env = os.environ.get("MC_SERVER_PROFILE")

    try:
        cmd_peek = args[0].lower() if args else ""
        if server_override and cmd_peek not in ("setup", "wizard", "pair-join"):
            hit = find_profile(server_override)
            if not hit:
                print(f"[FAIL] Server profile '{server_override}' not found. Run 'mcserver servers' to list profiles.", file=sys.stderr)
                return 1
            if hit.get("legacy_root"):
                os.environ["MC_CLUSTER_STATE_DIR"] = str(hit["state_dir"])
                os.environ.pop("MC_SERVER_PROFILE", None)
            else:
                os.environ["MC_SERVER_PROFILE"] = str(hit["profile"])
        elif server_override and cmd_peek == "pair-join":
            migrate_legacy_root_profile()
            slug_pj = _slugify_profile(server_override)
            os.environ["MC_SERVER_PROFILE"] = slug_pj
            rc = _dispatch_main(args, server_override=server_override)
            if rc != 0:
                pdir = profiles_root_dir() / slug_pj
                if pdir.is_dir() and not (pdir / "cluster_config.json").is_file():
                    shutil.rmtree(pdir, ignore_errors=True)
            return rc
        return _dispatch_main(args, server_override=server_override)
    except KeyboardInterrupt:
        print("\nCancelled.")
        return 130
    except CorruptStateError as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1
    finally:
        if prev_state_env is None:
            os.environ.pop("MC_CLUSTER_STATE_DIR", None)
        else:
            os.environ["MC_CLUSTER_STATE_DIR"] = prev_state_env
        if prev_prof_env is None:
            os.environ.pop("MC_SERVER_PROFILE", None)
        else:
            os.environ["MC_SERVER_PROFILE"] = prev_prof_env


def _maybe_resolve_moved_server_dir(cfg: dict[str, Any]) -> dict[str, Any]:
    """Ensure local `.pmw-server.json` marker exists, or interactively recover a moved/renamed server_dir."""
    srv_p = Path(str(cfg.get("server_dir") or "")).expanduser()
    if srv_p.is_dir():
        ensure_server_marker(cfg)
        return cfg
    if not sys.stdin.isatty():
        return cfg
    found = find_moved_server_dir(cfg)
    if found is None:
        return cfg
    prof_lbl = str(cfg.get("profile_name") or cfg.get("cluster_id") or "default")
    print(f"\n[INFO] Configured server folder missing: {srv_p}")
    print(f"       Found matching server folder for '{prof_lbl}' at: {found}")
    try:
        ans = input("Update config to use this folder? [Y/n]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return cfg
    if ans and ans not in ("y", "yes"):
        return cfg
    updated = apply_moved_server_dir(cfg, found)
    print(f"[ OK ] Updated server_dir to: {updated['server_dir']}")
    if _agent_alive(updated):
        try:
            _local_post(updated, "/v1/local/agent-shutdown", timeout=5.0)
            for _ in range(50):
                if not _agent_alive(updated):
                    break
                time.sleep(0.1)
            ensure_local_agent(updated)
        except Exception:
            pass
    return updated


def _dispatch_main(args: list[str], *, server_override: str = "") -> int:
    if not args or args[0] in ("help", "-h", "--help"):
        try:
            cfg_help = load_cluster_config()
        except CorruptStateError:
            cfg_help = None
        print_win_help(cfg_help)
        return 0

    cfg = load_cluster_config()
    cmd = args[0].lower()
    rest = args[1:]
    if cmd not in ("launch-check", "status-brief"):
        set_terminal_title()

    if cmd == "set-path":
        p = argparse.ArgumentParser()
        p.add_argument("path", nargs="?")
        p.add_argument("--yes", "-y", action="store_true")
        ns = p.parse_args(rest)
        if not ns.path or not str(ns.path).strip():
            print("Usage: mcserver set-path <server_folder_path> [--yes]", file=sys.stderr)
            return 2
        rt_cur = inspect_minecraft_runtime(
            cfg["server_dir"],
            server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
            tmux_session=cfg.get("tmux_session", "mc-cardboard"),
            mc_port=int(cfg.get("mc_port", 25565)),
        )
        if rt_cur["running"]:
            print("[FAIL] Minecraft is currently RUNNING. Stop it first ('mcserver off') before changing server path.", file=sys.stderr)
            return 1
        if str(load_ownership(cfg).get("mc_state") or "") == "paused":
            print("[FAIL] Server is currently PAUSED with providers active. Run 'mcserver off' first before changing server path.", file=sys.stderr)
            return 1
        ok_v, msg_v, valid_dir = validate_target_server_dir(cfg, ns.path)
        if not ok_v or valid_dir is None:
            print(f"[FAIL] {msg_v}", file=sys.stderr)
            return 1
        if not ns.yes:
            if not sys.stdin.isatty():
                print("[FAIL] Refused non-interactive set-path without '--yes'.", file=sys.stderr)
                return 1
            print(f"Update server_dir for profile '{cfg.get('profile_name') or cfg.get('cluster_id')}' to:")
            print(f"  {valid_dir}")
            try:
                ans = input("Proceed? [y/N]: ").strip().lower()
            except EOFError:
                ans = ""
            if ans not in ("y", "yes"):
                print("Cancelled.")
                return 130
        old_bkp = cfg.get("backups_dir")
        cfg = apply_moved_server_dir(cfg, valid_dir)
        print(f"[ OK ] Updated server_dir to: {cfg['server_dir']}")
        if cfg.get("backups_dir") != old_bkp:
            print(f"[ OK ] Updated backups_dir to: {cfg['backups_dir']}")
        if _agent_alive(cfg):
            try:
                _local_post(cfg, "/v1/local/agent-shutdown", timeout=5.0)
                if not _wait_for_agent_stop(cfg, timeout=5.0):
                    print("[WARN] Previous agent did not stop cleanly; restart it manually with 'mcserver agent restart'.", file=sys.stderr)
                else:
                    ensure_local_agent(cfg)
            except Exception:
                pass
        return 0

    if cmd in ("on", "start", "resume", "menu", "status", "backup", "restore", "sync-push", "cloud-seed"):
        cfg = _maybe_resolve_moved_server_dir(cfg)

    if cmd in ("servers", "profiles"):
        return cmd_servers()
    if cmd in ("use", "switch"):
        return cmd_use(rest)
    if cmd in ("server-remove", "profile-remove"):
        return cmd_server_remove(rest)

    if cmd in ("setup", "wizard"):
        from setup_wizard import run_setup_wizard
        p = argparse.ArgumentParser()
        p.add_argument("--role", default="")
        p.add_argument("--cluster", default="")
        p.add_argument("--my-name", default="")
        p.add_argument("--my-id", default="")
        p.add_argument("--server-path", default="")
        p.add_argument("--jar", default="")
        p.add_argument("--min-ram", default="")
        p.add_argument("--max-ram", default="")
        p.add_argument("--mc-port", type=int, default=None)
        p.add_argument("--voicechat-port", type=int, default=None)
        p.add_argument("--cloud-url", default="")
        p.add_argument("--cloud-storage", default="")
        p.add_argument("--cloud-sas", default="")
        p.add_argument("--s3-endpoint", default="")
        p.add_argument("--s3-bucket", default="")
        p.add_argument("--s3-region", default="")
        p.add_argument("--s3-key", default="")
        p.add_argument("--s3-secret", default="")
        p.add_argument("--duckdns-domain", default="")
        p.add_argument("--duckdns-token", default="")
        p.add_argument("--token", default="")
        p.add_argument("--profile", default="")
        p.add_argument("--new-profile", action="store_true")
        p.add_argument("--allow-friends-console", action="store_true")
        p.add_argument("--non-interactive", action="store_true")
        ns = p.parse_args(rest)
        return run_setup_wizard(
            role=ns.role,
            cluster_name=ns.cluster,
            node_name=ns.my_name,
            node_id=ns.my_id,
            server_path=ns.server_path,
            server_jar=ns.jar,
            min_ram=ns.min_ram,
            max_ram=ns.max_ram,
            mc_port=ns.mc_port,
            voicechat_port=ns.voicechat_port,
            cloud_url=ns.cloud_url,
            cloud_storage=ns.cloud_storage,
            cloud_sas=ns.cloud_sas,
            s3_endpoint=ns.s3_endpoint,
            s3_bucket=ns.s3_bucket,
            s3_region=ns.s3_region,
            s3_access_key=ns.s3_key,
            s3_secret_key=ns.s3_secret,
            duckdns_domain=ns.duckdns_domain,
            duckdns_token=ns.duckdns_token,
            invite_token=ns.token,
            allow_console_friends=(True if ns.allow_friends_console else None),
            non_interactive=ns.non_interactive,
            ensure_agent_cb=ensure_local_agent,
            profile=(ns.profile or server_override),
            new_profile=ns.new_profile,
        )
    if cmd == "pre-start":
        return cmd_pre_start(
            cfg,
            no_handover=("--no-handover" in rest),
            skip_backup=("--no-backup" in rest or "--skip-backup" in rest),
        )
    if cmd == "post-start":
        p = argparse.ArgumentParser()
        p.add_argument("--providers", default="")
        p.add_argument("--addresses", default="")
        ns = p.parse_args(rest)
        return cmd_post_start(cfg, ns.providers, ns.addresses)
    if cmd == "post-stop":
        return cmd_post_stop(cfg)
    if cmd == "status-brief":
        return cmd_status(cfg, brief=True)
    if cmd == "pair-init":
        p = argparse.ArgumentParser()
        p.add_argument("--my-id", default="")
        p.add_argument("--my-name", default="")
        p.add_argument("--my-ip", default="")
        p.add_argument("--peer-id", default="")
        p.add_argument("--peer-name", default="")
        p.add_argument("--peer-ip", default="")
        p.add_argument("--port", type=int, default=7842)
        p.add_argument("--coordinator-url", default=None)
        p.add_argument("--append", "--add", dest="append", action="store_true")
        p.add_argument("--invite", action="store_true")
        p.add_argument("--reset", action="store_true")
        return cmd_pair_init(cfg, p.parse_args(rest))
    if cmd == "peers":
        return cmd_peers(cfg)
    if cmd == "trust-owner":
        return cmd_trust_key(cfg, rest, owner_default=True)
    if cmd in ("trust-key", "peer-trust"):
        return cmd_trust_key(cfg, rest, owner_default=False)
    if cmd == "peer-add":
        p = argparse.ArgumentParser()
        p.add_argument("--id", required=True)
        p.add_argument("--name", default="")
        p.add_argument("--ip", action="append", default=[])
        p.add_argument("--port", type=int, default=7842)
        return cmd_peer_add(cfg, p.parse_args(rest))
    if cmd == "peer-remove":
        return cmd_peer_remove(cfg, rest[0] if rest else "")
    if cmd == "kick":
        target = next((a for a in rest if not a.startswith("-")), "")
        return cmd_kick(cfg, target, force=("--force" in rest))
    if cmd == "rotate-secret":
        return cmd_rotate_secret(cfg)
    if cmd == "admin":
        return cmd_admin(cfg, rest)
    if cmd == "owner":
        return cmd_owner(cfg, rest)
    if cmd in ("perms", "permissions"):
        return cmd_perms(cfg, rest)
    if cmd == "history":
        return cmd_history(cfg, rest)
    if cmd == "leave":
        return cmd_leave(cfg, force_abandon=("--force-abandon" in rest))
    if cmd == "pair-join":
        p = argparse.ArgumentParser()
        p.add_argument("token")
        p.add_argument("--my-id", default="")
        p.add_argument("--my-name", default="")
        p.add_argument("--my-ip", default="")
        p.add_argument("--smp-root", default="")
        p.add_argument("--port", type=int, default=0)
        return cmd_pair_join(cfg, p.parse_args(rest))
    if cmd in ("sync-push", "cloud-seed"):
        return cmd_sync_push(cfg, rest)
    if cmd == "cloud-cleanup":
        p = argparse.ArgumentParser()
        p.add_argument("--keep", type=int, default=5)
        p.add_argument("--dry-run", action="store_true")
        p.add_argument("--admin-key", default="")
        p.add_argument("--admin-secret", default="")
        ns = p.parse_args(rest)
        if not ns.dry_run and cfg.get("enabled") and not has_cluster_perm(cfg, "can_cleanup"):
            print("[FAIL] Cleanup permission required for 'mcserver cloud-cleanup' (use '--dry-run' to preview).", file=sys.stderr)
            return 1
        ok_c, msg_c, _ = cleanup_cloud_storage(
            cfg,
            keep_manifests=ns.keep,
            dry_run=ns.dry_run,
            admin_s3_access_key=ns.admin_key,
            admin_s3_secret_key=ns.admin_secret,
            progress_cb=lambda pct, m: print(f"  [{pct:3d}%] {m}", flush=True),
        )
        print(f"[{' OK ' if ok_c else 'FAIL'}] {msg_c}", file=(sys.stdout if ok_c else sys.stderr))
        return 0 if ok_c else 1
    if cmd == "cloud-pin":
        p = argparse.ArgumentParser()
        p.add_argument("manifest_sha256", nargs="?", default="")
        p.add_argument("--unpin", action="store_true")
        ns = p.parse_args(rest)
        if cfg.get("enabled") and not is_cluster_owner(cfg):
            print("[FAIL] Only the Cluster Owner can pin/unpin trusted cloud recovery manifests.", file=sys.stderr)
            return 1
        ok_pin, msg_pin, _ = pin_cloud_manifest(cfg, ns.manifest_sha256, unpin=ns.unpin)
        print(f"[{' OK ' if ok_pin else 'FAIL'}] {msg_pin}", file=(sys.stdout if ok_pin else sys.stderr))
        return 0 if ok_pin else 1
    if cmd == "handover":
        if cfg.get("enabled") and not has_cluster_perm(cfg, "can_host"):
            print("[FAIL] Hosting permission ('can_host') is disabled for this member.", file=sys.stderr)
            return 1
        ok, msg, _new_own = run_handover_and_sync_cloud(
            cfg,
            progress_cb=lambda pct, m: print(f"  [{pct:3d}%] {m}", flush=True),
        )
        print(f"[{' OK ' if ok else 'FAIL'}] {msg}")
        return 0 if ok else 1
    if cmd == "recover":
        if cfg.get("enabled") and not has_cluster_perm(cfg, "can_recover"):
            print("[FAIL] Recover permission required for 'mcserver recover'. Ask a cluster admin.", file=sys.stderr)
            return 1
        ok, msg, _ = recover_ownership(cfg, confirm_peer_offline=("--confirm-peer-offline" in rest))
        print(f"[{' OK ' if ok else 'FAIL'}] {msg}")
        return 0 if ok else 1
    if cmd in ("handover-abort", "abort-handover"):
        ok, msg, _ = abort_stuck_handover(cfg, force=("--force" in rest))
        print(f"[{' OK ' if ok else 'FAIL'}] {msg}")
        return 0 if ok else 1
    if cmd == "launch-check":
        p = argparse.ArgumentParser()
        p.add_argument("--record", default="")
        p.add_argument("--record-current", action="store_true")
        ns = p.parse_args(rest)
        return cmd_launch_check(cfg, record_sha=ns.record, record_current=ns.record_current)
    if cmd == "idle":
        from utils.wake_proxy import clamp_idle_minutes
        sub = rest[0].lower() if rest else "status"
        if sub == "off":
            cfg["idle_shutdown_enabled"] = False
            save_cluster_config(cfg)
            print("[ OK ] Idle Auto-Off DISABLED (server will stay on even when empty)")
            return 0
        if sub == "on" or sub.isdigit():
            cfg["idle_shutdown_enabled"] = True
            if sub.isdigit():
                cfg["idle_shutdown_minutes"] = clamp_idle_minutes(sub)
            else:
                p = argparse.ArgumentParser(prog="mcserver idle on")
                p.add_argument("--minutes", "-m", type=int, default=None)
                ns = p.parse_args(rest[1:])
                if ns.minutes is not None:
                    cfg["idle_shutdown_minutes"] = clamp_idle_minutes(ns.minutes)
            save_cluster_config(cfg)
            mins = clamp_idle_minutes(cfg.get("idle_shutdown_minutes"))
            print(f"[ OK ] Idle Auto-Off ENABLED ({mins} min with 0 players -> graceful 'mcserver off')")
            return 0
        if sub == "status":
            en = bool(cfg.get("idle_shutdown_enabled", True))
            mins = clamp_idle_minutes(cfg.get("idle_shutdown_minutes"))
            if _agent_alive(cfg):
                try:
                    code_i, data_i = _local_get(cfg, "/v1/local/idle/status", timeout=4.0)
                except Exception:
                    code_i, data_i = 0, {}
                if code_i == 200 and data_i.get("ok"):
                    print(f"Idle Auto-Off: {'ENABLED' if en else 'DISABLED'} ({mins} min threshold)")
                    if en and data_i.get("last_players") == 0 and int(data_i.get("empty_seconds") or 0) > 0:
                        print(f"  Empty for:   {data_i['empty_seconds']}s / {mins * 60}s")
                    elif data_i.get("last_players") is not None:
                        print(f"  Last check:  {data_i['last_players']} player(s) online")
                    if data_i.get("last_trigger_msg"):
                        print(f"  Last trigger: {data_i['last_trigger_msg']}")
                    if data_i.get("last_error"):
                        print(f"  Last error:  {data_i['last_error']}")
                    return 0
            print(f"Idle Auto-Off: {'ENABLED' if en else 'DISABLED'} ({mins} min threshold)")
            return 0
        print("Usage: mcserver idle [status|on [--minutes N]|<minutes>|off]", file=sys.stderr)
        return 2
    if cmd == "wake":
        from utils.wake_proxy import (
            clamp_wake_cooldown,
            get_wake_start_log_path,
            normalize_wake_mode,
            normalize_wake_providers,
            relay_ssh_config_warning,
        )
        sub = rest[0].lower() if rest else "status"
        if sub == "on":
            p = argparse.ArgumentParser(prog="mcserver wake on")
            p.add_argument("--mode", default=None, choices=("local", "crossplay"))
            p.add_argument("--providers", default=None, help="Comma-separated crossplay providers: playit,tailscale,azure,full")
            p.add_argument("--cooldown", type=int, default=None)
            p.add_argument("--auto-connect", dest="auto_connect", action="store_true", default=None)
            p.add_argument("--no-auto-connect", dest="auto_connect", action="store_false")
            p.add_argument("--notify", dest="notify", action="store_true", default=None)
            p.add_argument("--no-notify", dest="notify", action="store_false")
            ns = p.parse_args(rest[1:])
            cfg["wake_on_join"] = True
            if ns.mode is not None:
                cfg["wake_mode"] = normalize_wake_mode(ns.mode)
            if ns.providers is not None:
                try:
                    cfg["wake_providers"] = normalize_wake_providers(ns.providers, strict=True)
                except ValueError as exc:
                    print(f"[FAIL] {exc}", file=sys.stderr)
                    return 2
            if ns.cooldown is not None:
                cfg["wake_cooldown_seconds"] = clamp_wake_cooldown(ns.cooldown)
            if ns.auto_connect is not None:
                cfg["wake_auto_connect"] = bool(ns.auto_connect)
            if ns.notify is not None:
                cfg["wake_notify"] = bool(ns.notify)
            save_cluster_config(cfg)
            msg_extra = ""
            if _agent_alive(cfg):
                try:
                    code_w, data_w = _local_post(cfg, "/v1/local/wake/sync", {}, timeout=5.0)
                except Exception as exc:
                    print(f"[FAIL] Saved wake settings, but failed to sync local agent: {exc}", file=sys.stderr)
                    return 1
                if code_w != 200 or not data_w.get("ok"):
                    print(f"[FAIL] Saved wake settings, but agent wake sync failed: {data_w.get('msg') or f'HTTP {code_w}'}", file=sys.stderr)
                    return 1
                msg_extra = f" | agent listening={data_w.get('listening')}"
            else:
                msg_extra = " | start agent ('mcserver agent start') to listen"
            mode_w = normalize_wake_mode(cfg.get("wake_mode"))
            provs_w = normalize_wake_providers(cfg.get("wake_providers"))
            prov_part = f", providers={','.join(provs_w)}" if mode_w == "crossplay" else ""
            print(
                f"[ OK ] Wake-on-Join ENABLED (127.0.0.1:{cfg.get('mc_port', 25565)}, "
                f"mode={mode_w}{prov_part}, "
                f"cooldown={clamp_wake_cooldown(cfg.get('wake_cooldown_seconds'))}s{msg_extra})"
            )
            if ns.providers is not None and mode_w != "crossplay":
                print("[NOTE] Wake providers apply when mode=crossplay (use 'mcserver wake on --mode crossplay').")
            if "azure" in provs_w:
                az_warn = relay_ssh_config_warning(cfg)
                if az_warn:
                    print(f"[WARN] {az_warn}", file=sys.stderr)
            return 0
        if sub == "off":
            cfg["wake_on_join"] = False
            save_cluster_config(cfg)
            if _agent_alive(cfg):
                try:
                    _local_post(cfg, "/v1/local/wake/sync", {}, timeout=5.0)
                except Exception as exc:
                    print(f"[WARN] Saved wake=off, but failed to notify agent: {exc}", file=sys.stderr)
            print("[ OK ] Wake-on-Join DISABLED")
            return 0
        if sub == "status":
            live_st = None
            if _agent_alive(cfg):
                try:
                    code_w, data_w = _local_get(cfg, "/v1/local/wake/status", timeout=4.0)
                    if code_w == 200 and data_w.get("ok"):
                        live_st = data_w
                except Exception:
                    live_st = None
            en = bool(cfg.get("wake_on_join", False))
            mode_w = normalize_wake_mode(cfg.get("wake_mode"))
            provs_w = normalize_wake_providers(cfg.get("wake_providers"))
            prov_part = f", providers={','.join(provs_w)}" if mode_w == "crossplay" else ""
            cd_w = clamp_wake_cooldown(cfg.get("wake_cooldown_seconds"))
            log_w = str((live_st or {}).get("log_path") or get_wake_start_log_path())
            if live_st is not None:
                print(
                    f"Wake-on-Join: {'ENABLED' if en else 'DISABLED'} "
                    f"({live_st.get('host', '127.0.0.1')}:{live_st.get('port', cfg.get('mc_port', 25565))}, "
                    f"mode={mode_w}{prov_part}, cooldown={cd_w}s, listening={live_st.get('listening')})"
                )
                print(f"  Start log:    {log_w}")
                if live_st.get("last_trigger_msg"):
                    print(f"  Last trigger: {live_st['last_trigger_msg']}")
                if live_st.get("last_error"):
                    print(f"  Last error:   {live_st['last_error']}")
            else:
                print(f"Wake-on-Join: {'ENABLED' if en else 'DISABLED'} (mode={mode_w}{prov_part}, cooldown={cd_w}s, agent stopped)")
                print(f"  Start log:    {log_w}")
            if mode_w == "crossplay" and "azure" in provs_w:
                az_warn = relay_ssh_config_warning(cfg)
                if az_warn:
                    print(f"[WARN] {az_warn}", file=sys.stderr)
            return 0
        print("Usage: mcserver wake [status|on [--mode local|crossplay] [--providers LIST] [--cooldown SEC]|off]", file=sys.stderr)
        return 2
    if cmd == "agent":
        sub = rest[0].lower() if rest else "status"
        if sub == "start":
            ok, msg = ensure_local_agent(cfg)
            print(f"[{' OK ' if ok else 'FAIL'}] {msg}")
            return 0 if ok else 1
        if sub == "stop":
            if not _agent_alive(cfg):
                print(f"MC Host Agent: already stopped (port {cfg.get('agent_port', 7842)})")
                return 0
            try:
                code_s, data_s = _local_post(cfg, "/v1/local/agent-shutdown", timeout=5.0)
            except Exception as exc:
                print(f"[FAIL] Could not stop agent: {exc}", file=sys.stderr)
                return 1
            if code_s == 200 and data_s.get("ok"):
                if not _wait_for_agent_stop(cfg, timeout=5.0):
                    print(f"[FAIL] MC Host Agent did not stop within 5s (port {cfg.get('agent_port', 7842)})", file=sys.stderr)
                    return 1
                print(f"[ OK ] MC Host Agent stopped (port {cfg.get('agent_port', 7842)})")
                return 0
            print(f"[FAIL] {data_s.get('msg') or f'HTTP {code_s}'}", file=sys.stderr)
            return 1
        alive = _agent_alive(cfg)
        print(f"MC Host Agent: {'running' if alive else 'stopped'} (port {cfg.get('agent_port', 7842)})")
        return 0 if alive else 1
    if cmd in ("domain", "ddns"):
        sub = rest[0].lower() if rest else "status"
        if sub in ("off", "clear", "disable"):
            cfg["duckdns_domain"] = ""
            cfg["duckdns_token"] = ""
            save_cluster_config(cfg)
            print("[ OK ] DuckDNS constant domain disabled for this profile.")
            return 0
        if sub == "set":
            if len(rest) < 3:
                print("Usage: mcserver domain set <subdomain.duckdns.org> <token>", file=sys.stderr)
                return 2
            s_dom, full_dom = normalize_duckdns_domain(rest[1])
            tok = rest[2].strip()
            if not s_dom or not tok:
                print("[FAIL] Invalid DuckDNS subdomain or empty token.", file=sys.stderr)
                return 1
            cur_prof = str(cfg.get("profile_name") or "")
            for prof in list_server_profiles():
                p_name = str(prof.get("profile") or "")
                p_dom = str((prof.get("config") or {}).get("duckdns_domain") or "").strip().lower()
                if p_name != cur_prof and p_dom == full_dom:
                    print(f"[WARN] Profile '{p_name}' already uses '{full_dom}'. Use a distinct subdomain per server profile.")
            cfg["duckdns_domain"] = full_dom
            cfg["duckdns_token"] = tok
            save_cluster_config(cfg)
            print(f"[ OK ] Configured DuckDNS domain: {full_dom}")
            print("       Tailscale crossplay starts will auto-update this domain to the active host.")
            return 0
        dom = str(cfg.get("duckdns_domain") or "").strip()
        tok = str(cfg.get("duckdns_token") or "").strip()
        if not dom or not tok:
            print("DuckDNS Domain: not configured")
            print("Usage: mcserver domain set <subdomain.duckdns.org> <token>  |  mcserver domain off")
            return 0
        mc_p = int(cfg.get("mc_port") or 25565)
        disp = dom if mc_p == 25565 else f"{dom}:{mc_p}"
        print(f"DuckDNS Domain: {disp} (token configured)")
        return 0

    # Full native server lifecycle commands (used on Windows, or directly via mc_cli.py)
    if cmd in ("on", "start"):
        if cfg.get("enabled") and not has_cluster_perm(cfg, "can_host"):
            print("[FAIL] Hosting permission ('can_host') is disabled for this member.", file=sys.stderr)
            return 1
        return cmd_win_on(cfg, rest)
    if cmd == "pause":
        if cfg.get("enabled") and not has_cluster_perm(cfg, "can_host"):
            print("[FAIL] Hosting permission ('can_host') is disabled for this member.", file=sys.stderr)
            return 1
        return cmd_win_pause(cfg, rest)
    if cmd == "resume":
        if cfg.get("enabled") and not has_cluster_perm(cfg, "can_host"):
            print("[FAIL] Hosting permission ('can_host') is disabled for this member.", file=sys.stderr)
            return 1
        return cmd_win_resume(cfg, rest)
    if cmd in ("off", "shutdown", "stop"):
        if cfg.get("enabled") and not has_cluster_perm(cfg, "can_host"):
            print("[FAIL] Hosting permission ('can_host') is disabled for this member.", file=sys.stderr)
            return 1
        return cmd_win_off(cfg)
    if cmd == "restart" or (cmd == "full" and rest and rest[0].lower() == "restart"):
        if cfg.get("enabled") and not has_cluster_perm(cfg, "can_host"):
            print("[FAIL] Hosting permission ('can_host') is disabled for this member.", file=sys.stderr)
            return 1
        return cmd_restart(cfg)
    if cmd == "update":
        return cmd_self_update(cfg, rest)
    if cmd == "uninstall":
        return cmd_self_uninstall(cfg, rest)
    if cmd == "menu":
        return cmd_menu(cfg)
    if cmd == "status":
        watch_flag = any(a in ("--watch", "-w") for a in rest)
        return cmd_status(cfg, brief=False, watch=watch_flag)
    if cmd == "backup":
        if cfg.get("enabled") and not has_cluster_perm(cfg, "can_backup"):
            print("[FAIL] Backup permission ('can_backup') is disabled for this member.", file=sys.stderr)
            return 1
        return cmd_win_backup(cfg, rest)
    if cmd == "restore":
        if cfg.get("enabled") and not has_cluster_perm(cfg, "can_backup"):
            print("[FAIL] Backup/restore permission ('can_backup') is disabled for this member.", file=sys.stderr)
            return 1
        return cmd_win_restore(cfg, rest)
    if cmd == "console":
        inline = any(a in ("--inline", "--here", "--attach") for a in rest)
        force_win = any(a in ("--window", "--new-window") for a in rest)
        pause_exit = ("--pause-on-stop" in rest)
        return cmd_win_console(
            cfg,
            inline=inline,
            force_window=force_win,
            pause_on_stop=pause_exit,
            server_override=server_override,
        )

    print(f"Unknown command: {' '.join(args)}", file=sys.stderr)
    print_win_help(cfg)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
