#!/usr/bin/env python3
"""Unified cross-platform CLI & server manager for passmyworld-cli."""
from __future__ import annotations

import argparse
import base64
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

try:
    import requests
except ImportError:
    requests = None

from utils import backup_manager
from utils.cloud_sync import (
    acquire_cloud_lock,
    cleanup_cloud_storage,
    cloud_configured,
    fetch_cloud_state,
    mark_cloud_stopped,
    pull_server_from_cloud,
    push_server_to_cloud,
    register_cloud_peer,
    release_cloud_reservation,
    remove_cloud_peer,
    reserve_cloud_start,
)
from utils.cluster_state import (
    LOCAL_TOKEN_HEADER,
    _slugify_profile,
    allocate_next_agent_port,
    append_history,
    cluster_mutex,
    evaluate_local_start_safety,
    find_profile,
    generate_cluster_secret,
    get_active_profile_name,
    get_cluster_state_dir,
    get_or_create_local_token,
    is_console_allowed,
    list_server_profiles,
    load_cluster_config,
    load_ownership,
    merge_remote_peers,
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
    sign_cluster_headers,
)
from utils.handover import perform_handover_to_me, recover_ownership
from utils.process_guard import inspect_minecraft_runtime, is_port_listening_tcp, wait_for_minecraft_stopped
from utils.providers_win import (
    _query_systemd_playit_address,
    _systemd_playit_active,
    collect_tailscale_info,
    get_lan_ipv4,
    has_systemd_playit,
)
from utils.tui import (
    BOLD,
    CYAN,
    DIM,
    GREEN,
    RESET,
    YELLOW,
    box_lines,
    detect_mc_log_stage,
    enable_terminal_vt,
    format_status_row,
    print_help_box,
    print_startup_summary,
    print_status_box,
    prompt_mode_tui,
    prompt_providers_tui,
    resolve_active_host_info,
    run_with_live_box,
    run_with_progress_box,
    ui_is_live,
)


def _agent_base_url(cfg: dict[str, Any]) -> str:
    return f"http://127.0.0.1:{int(cfg.get('agent_port') or 7842)}"


def _ping_agent(port: int) -> tuple[bool, dict[str, Any]]:
    if requests is None:
        return is_port_listening_tcp(int(port or 7842)), {}
    try:
        r = requests.get(f"http://127.0.0.1:{int(port or 7842)}/v1/cluster/ping", timeout=1.5)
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


def _local_get(cfg: dict[str, Any], path: str, timeout: float = 5.0, token: str | None = None) -> tuple[int, dict[str, Any]]:
    if requests is None:
        raise RuntimeError("Python 'requests' library is required")
    r = requests.get(f"{_agent_base_url(cfg)}{path}", headers=_local_headers(token), timeout=timeout)
    return r.status_code, r.json()


def _local_post(
    cfg: dict[str, Any],
    path: str,
    body: dict[str, Any] | None = None,
    timeout: float = 30.0,
    token: str | None = None,
) -> tuple[int, dict[str, Any]]:
    if requests is None:
        raise RuntimeError("Python 'requests' library is required")
    r = requests.post(f"{_agent_base_url(cfg)}{path}", json=(body or {}), headers=_local_headers(token), timeout=timeout)
    return r.status_code, r.json()


# ---------------------------------------------------------------------------
# Cluster Hooks (used by both Fedora Bash mcserver & Windows CLI)
# ---------------------------------------------------------------------------

def _format_op_elapsed(elapsed_s: Any) -> str:
    sec = max(0, int(elapsed_s or 0))
    return f"{sec // 60}m {sec % 60}s" if sec >= 60 else f"{sec}s"


def _set_local_operation(cfg: dict[str, Any], state: str, detail: str = "", ttl_s: int = 1800) -> None:
    try:
        _local_post(cfg, "/v1/local/operation", {"state": state, "detail": detail, "ttl_s": ttl_s}, timeout=2.5)
    except Exception:
        pass


def _check_peer_active_operations(cfg: dict[str, Any], *, skip_peer_poll: str = "") -> tuple[bool, str]:
    peers = cfg.get("peers") or {}
    if not peers:
        return True, ""
    for pid, ok_p, _msg_p, pdata in query_peers_parallel(cfg, timeout=(1.5, 3.0)):
        if not ok_p or (skip_peer_poll and pid == skip_peer_poll):
            continue
        op = pdata.get("active_operation") or {}
        op_state = str(op.get("state") or "idle").lower()
        if op_state not in ("", "idle"):
            pname = str((peers.get(pid) or {}).get("name") or pid)
            det = str(op.get("detail") or op_state)
            el = _format_op_elapsed(op.get("elapsed_s"))
            return (
                False,
                f"Cannot start: {pname} ({pid}) is already {op_state} ({det}, {el} ago). Wait until they finish instead of racing.",
            )
    return True, ""


def cmd_pre_start(cfg: dict[str, Any], *, no_handover: bool = False, skip_backup: bool = False) -> int:
    if not cfg.get("enabled"):
        return 0
    ensure_local_agent(cfg)
    ok_busy, msg_busy = _check_peer_active_operations(cfg)
    if not ok_busy:
        print(f"[FAIL] {msg_busy}", file=sys.stderr)
        return 1
    own = load_ownership(cfg)
    rt = inspect_minecraft_runtime(
        cfg["server_dir"],
        server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
        tmux_session=cfg.get("tmux_session", "mc-cardboard"),
        mc_port=int(cfg.get("mc_port", 25565)),
    )

    if cloud_configured(cfg):
        ok_cs, msg_cs, cstate = fetch_cloud_state(cfg)
        if not ok_cs:
            print(f"[FAIL] Fail-closed: cannot verify Cloudflare Durable Object lock ({msg_cs})", file=sys.stderr)
            return 1

        my_id = cfg["node_id"]
        c_epoch = int(cstate.get("epoch") or 0)
        c_owner = str(cstate.get("owner_id") or "")
        c_owner_name = str(cstate.get("owner_name") or c_owner)
        c_mc_state = str(cstate.get("mc_state") or "stopped")
        c_sync_state = str(cstate.get("sync_state") or "uninitialized")
        c_manifest = str(cstate.get("manifest_sha256") or "")
        c_pending = cstate.get("pending_start")
        if isinstance(c_pending, dict) and c_pending.get("node_id") and c_pending.get("node_id") != my_id:
            p_who = str(c_pending.get("node_name") or c_pending.get("node_id"))
            p_what = str(c_pending.get("detail") or c_pending.get("phase") or "starting")
            print(f"[FAIL] Fail-closed: {p_who} is already syncing/starting in Cloud ({p_what}). Wait until they finish.", file=sys.stderr)
            return 1
        skip_peer_poll = ""

        if c_epoch > 0 and c_owner and c_owner != my_id:
            if c_mc_state == "running":
                if no_handover:
                    print(f"[FAIL] Minecraft is running on {c_owner_name} ({c_owner}).", file=sys.stderr)
                    return 1
                _set_local_operation(cfg, "handover", f"Handover from {c_owner_name}")
                ok_rsv, msg_rsv, _ = reserve_cloud_start(cfg, phase="handover", detail=f"Live handover from {c_owner_name}")
                if not ok_rsv:
                    print(f"[FAIL] {msg_rsv}", file=sys.stderr)
                    return 1
                if not ui_is_live():
                    print(f"[INFO] Minecraft is currently running on {c_owner_name} ({c_owner}). Starting safe live handover...")
                (ok_h, msg_h, new_own), _ = run_with_progress_box(
                    f"MC SERVER • HANDOVER ({c_owner_name} -> {cfg['node_name']})",
                    lambda cb: perform_handover_to_me(
                        cfg,
                        expected_owner_id=c_owner,
                        progress_cb=cb,
                        backup_mode=("off" if skip_backup else None),
                    ),
                    label="Live Handover",
                )
                if not ok_h:
                    print(f"[FAIL] {msg_h}", file=sys.stderr)
                    return 1
                if new_own.get("last_manifest_sha256"):
                    c_manifest = str(new_own["last_manifest_sha256"])
                skip_peer_poll = c_owner
                print(format_status_row("ok", "Live Handover", msg_h, msg_width=0) if ui_is_live() else f"[ OK ] {msg_h}")
            elif c_sync_state != "synced" or not c_manifest:
                # Previous owner stopped without finishing cloud upload; try P2P handover if reachable
                ok_p, _, _ = query_peer_status(cfg, c_owner, timeout=4.0)
                if ok_p and not no_handover:
                    _set_local_operation(cfg, "handover", f"Direct handover from {c_owner_name}")
                    ok_rsv, msg_rsv, _ = reserve_cloud_start(cfg, phase="handover", detail=f"Direct handover from {c_owner_name}")
                    if not ok_rsv:
                        print(f"[FAIL] {msg_rsv}", file=sys.stderr)
                        return 1
                    if not ui_is_live():
                        print(f"[INFO] {c_owner_name} has unsynced local state and is online. Pulling via direct handover...")
                    (ok_h, msg_h, new_own), _ = run_with_progress_box(
                        f"MC SERVER • HANDOVER ({c_owner_name} -> {cfg['node_name']})",
                        lambda cb: perform_handover_to_me(
                            cfg,
                            expected_owner_id=c_owner,
                            progress_cb=cb,
                            backup_mode=("off" if skip_backup else None),
                        ),
                        label="Direct Handover",
                    )
                    if not ok_h:
                        print(f"[FAIL] {msg_h}", file=sys.stderr)
                        return 1
                    if new_own.get("last_manifest_sha256"):
                        c_manifest = str(new_own["last_manifest_sha256"])
                    skip_peer_poll = c_owner
                else:
                    print(
                        f"[FAIL] Fail-closed: previous host '{c_owner_name}' stopped without finishing cloud upload (sync_state={c_sync_state}) and is offline.\n"
                        f"Ask {c_owner_name} to run 'mcserver sync-push' (or bring their PC online).",
                        file=sys.stderr,
                    )
                    return 1
            else:
                # Check if online previous host has unpushed offline mod/config edits before pulling Cloud
                handled_via_p2p = False
                if not no_handover and c_owner in (cfg.get("peers") or {}):
                    ok_p, _, pdata = query_peer_status(cfg, c_owner, timeout=2.0)
                    if ok_p:
                        skip_peer_poll = c_owner
                        if (pdata.get("runtime") or {}).get("running") or pdata.get("local_offline_changes"):
                            _set_local_operation(cfg, "handover", f"Live peer sync from {c_owner_name}")
                            ok_rsv, msg_rsv, _ = reserve_cloud_start(cfg, phase="handover", detail=f"Peer sync from {c_owner_name}")
                            if not ok_rsv:
                                print(f"[FAIL] {msg_rsv}", file=sys.stderr)
                                return 1
                            if not ui_is_live():
                                print(f"[INFO] {c_owner_name} is online with newer local changes. Syncing via direct handover...")
                            (ok_h, msg_h, new_own), _ = run_with_progress_box(
                                f"MC SERVER • HANDOVER ({c_owner_name} -> {cfg['node_name']})",
                                lambda cb: perform_handover_to_me(
                                    cfg,
                                    expected_owner_id=c_owner,
                                    progress_cb=cb,
                                    backup_mode=("off" if skip_backup else None),
                                ),
                                label="Direct Handover",
                            )
                            if not ok_h:
                                print(f"[FAIL] {msg_h}", file=sys.stderr)
                                return 1
                            if new_own.get("last_manifest_sha256"):
                                c_manifest = str(new_own["last_manifest_sha256"])
                            handled_via_p2p = True
                            print(format_status_row("ok", "Live Peer Sync", msg_h, msg_width=0) if ui_is_live() else f"[ OK ] {msg_h}")

                # Other PC is stopped & cloud is synced -> pull directly from cloud even if other PC is OFF!
                if not handled_via_p2p and (own.get("last_manifest_sha256") != c_manifest or not (Path(cfg["server_dir"]).expanduser() / "world").is_dir()):
                    _set_local_operation(cfg, "pulling_cloud", f"Cloud Download ({c_owner_name})")
                    ok_rsv, msg_rsv, _ = reserve_cloud_start(cfg, phase="pulling_cloud", detail=f"Cloud Download ({c_owner_name})")
                    if not ok_rsv:
                        print(f"[FAIL] {msg_rsv}", file=sys.stderr)
                        return 1
                    if not ui_is_live():
                        print(f"[INFO] Latest world is in cloud from {c_owner_name} (even if their PC is OFF). Syncing delta...")
                    (ok_pull, msg_pull), _ = run_with_progress_box(
                        f"MC SERVER • CLOUD PULL ({c_owner_name})",
                        lambda cb: pull_server_from_cloud(
                            cfg,
                            manifest_sha256=c_manifest,
                            progress_cb=cb,
                            backup_mode=("off" if skip_backup else None),
                        ),
                        label="Cloud Download",
                    )
                    if not ok_pull:
                        print(f"[FAIL] Cloud sync pull failed: {msg_pull}", file=sys.stderr)
                        return 1
                    print(format_status_row("ok", "Cloud Sync", msg_pull, msg_width=0) if ui_is_live() else f"[ OK ] {msg_pull}")
        elif c_epoch > 0 and c_owner == my_id and c_sync_state == "synced" and c_manifest:
            # If we somehow missed a cloud update, pull if local doesn't have a world or jar
            srv_p = Path(cfg["server_dir"]).expanduser()
            jar_name = str(cfg.get("server_jar") or "").strip()
            missing_jar = bool(jar_name and not (srv_p / jar_name).is_file())
            if not (srv_p / "world").is_dir() or missing_jar:
                _set_local_operation(cfg, "pulling_cloud", "Cloud Restore")
                ok_rsv, msg_rsv, _ = reserve_cloud_start(cfg, phase="pulling_cloud", detail="Cloud Restore")
                if not ok_rsv:
                    print(f"[FAIL] {msg_rsv}", file=sys.stderr)
                    return 1
                if not ui_is_live():
                    print("[INFO] Restoring world from cloud...")
                (ok_pull, msg_pull), _ = run_with_progress_box(
                    "MC SERVER • CLOUD RESTORE",
                    lambda cb: pull_server_from_cloud(
                        cfg,
                        manifest_sha256=c_manifest,
                        progress_cb=cb,
                        backup_mode=("off" if skip_backup else None),
                    ),
                    label="Cloud Download",
                )
                if not ok_pull:
                    print(f"[FAIL] Cloud sync pull failed: {msg_pull}", file=sys.stderr)
                    return 1

        # Also check reachable peers aren't running Minecraft unexpectedly
        for pid in (cfg.get("peers") or {}).keys():
            if pid == my_id or pid == skip_peer_poll:
                continue
            ok_p, _, pdata = query_peer_status(cfg, pid, timeout=2.5)
            if ok_p and (pdata.get("runtime") or {}).get("running"):
                print(f"[FAIL] Fail-closed: peer '{pid}' reports Minecraft is running!", file=sys.stderr)
                return 1

        ok_acq, msg_acq, new_cstate = acquire_cloud_lock(cfg)
        if not ok_acq:
            print(f"[FAIL] Cloud lock rejected start: {msg_acq}", file=sys.stderr)
            return 1
        with cluster_mutex(timeout_seconds=10.0):
            own = load_ownership(cfg)
            own["epoch"] = int(new_cstate.get("epoch") or own.get("epoch") or 1)
            own["owner_id"] = my_id
            own["owner_name"] = cfg["node_name"]
            own["mc_state"] = "running"
            own["transfer_state"] = "idle"
            if c_manifest:
                own["last_manifest_sha256"] = c_manifest
            save_ownership(own)
        return 0

    safety = evaluate_local_start_safety(cfg, own, rt)
    if safety["can_start"]:
        if safety.get("unclean_previous_exit"):
            print(f"[WARN] {safety['reason']}")
            sess_lock = Path(cfg["server_dir"]).expanduser() / "world" / "session.lock"
            if sess_lock.exists() and not rt["java_pids"] and not rt["tcp_port_open"]:
                sess_lock.unlink(missing_ok=True)
                print("[ OK ] Cleared stale world/session.lock after confirming no Java process is running.")
        return 0

    if safety.get("needs_handover") and not no_handover:
        _set_local_operation(cfg, "handover", "P2P Peer Handover")
        if not ui_is_live():
            print(f"[INFO] {safety['reason']}")
            print("[INFO] Initiating safe two-computer hosting handover...")

        (ok, msg, _), _ = run_with_progress_box(
            "MC SERVER • PEER HANDOVER",
            lambda cb: perform_handover_to_me(cfg, progress_cb=cb, backup_mode=("off" if skip_backup else None)),
            label="Peer Handover",
        )
        if not ok:
            print(f"[FAIL] {msg}", file=sys.stderr)
            return 1
        print(format_status_row("ok", "Handover", msg, msg_width=0) if ui_is_live() else f"[ OK ] {msg}")
        return 0

    print(f"[FAIL] {safety['reason']}", file=sys.stderr)
    return 1


def cmd_post_start(cfg: dict[str, Any], providers_csv: str = "", addresses_json: str = "") -> int:
    if not cfg.get("enabled"):
        return 0
    with cluster_mutex(timeout_seconds=10.0):
        own = load_ownership(cfg)
        own["mc_state"] = "running"
        rt = inspect_minecraft_runtime(
            cfg["server_dir"],
            server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
            tmux_session=cfg.get("tmux_session", "mc-cardboard"),
            mc_port=int(cfg.get("mc_port", 25565)),
        )
        own["mc_pid"] = rt["java_pids"][0] if rt["java_pids"] else None
        own["active_providers"] = [p.strip() for p in providers_csv.split(",") if p.strip()]
        if addresses_json:
            try:
                own["joining_addresses"] = json.loads(addresses_json)
            except Exception:
                pass
        append_history(own, "server_started", f"providers={providers_csv or 'local'}")
        save_ownership(own)
    return 0


def cmd_post_stop(cfg: dict[str, Any]) -> int:
    if not cfg.get("enabled"):
        return 0
    try:
        with cluster_mutex(timeout_seconds=15.0):
            own = load_ownership(cfg)
            rt = inspect_minecraft_runtime(
                cfg["server_dir"],
                server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
                tmux_session=cfg.get("tmux_session", "mc-cardboard"),
                mc_port=int(cfg.get("mc_port", 25565)),
            )
            if rt["running"]:
                print("[WARN] Minecraft/Java still detected; keeping mc_state=running", file=sys.stderr)
                return 1
            own["mc_state"] = "stopped"
            own["mc_pid"] = None
            own["active_providers"] = []
            own["joining_addresses"] = {}
            append_history(own, "server_stopped", "graceful")
            save_ownership(own)

            if cloud_configured(cfg):
                _set_local_operation(cfg, "pushing_cloud", "Uploading updated server to Cloud")
                try:
                    mark_cloud_stopped(cfg)
                    if not ui_is_live():
                        print("[INFO] Syncing updated world files to Cloud so the other PC can host even when this PC is OFF...")
                    (ok_push, msg_push, cstate), push_s = run_with_progress_box(
                        "MC SERVER • CLOUD SYNC",
                        lambda cb: push_server_to_cloud(cfg, backup_file=str(own.get("last_backup_file") or ""), progress_cb=cb),
                        label="Cloud Upload",
                    )
                    if not ok_push:
                        print(f"[WARN] Cloud sync upload incomplete: {msg_push}", file=sys.stderr)
                        print("[WARN] Re-run 'mcserver sync-push' before shutting down your PC.", file=sys.stderr)
                        return 1
                    own2 = load_ownership(cfg)
                    own2["epoch"] = int(cstate.get("epoch") or own2.get("epoch") or 1)
                    own2["last_manifest_sha256"] = str(cstate.get("manifest_sha256") or "")
                    save_ownership(own2)
                    if ui_is_live():
                        print(format_status_row("ok", "Cloud Sync", msg_push, f"{push_s:.2f}s", msg_width=0))
                        print()
                    else:
                        print(f"[ OK ] {msg_push}")
                finally:
                    _set_local_operation(cfg, "idle")
    except TimeoutError as e:
        print(f"[WARN] Local ownership state update deferred ({e}). Run 'mcserver sync-push' if Cloud is dirty.", file=sys.stderr)
        return 1
    return 0


# ---------------------------------------------------------------------------
# Pairing Commands
# ---------------------------------------------------------------------------

def _detect_local_endpoints(port: int) -> list[str]:
    eps: list[str] = []
    if os.environ.get("MC_PAIR_SKIP_AUTO_IP", "") == "1":
        return eps
    ts = collect_tailscale_info()
    if ts.get("ipv4") and f"{ts['ipv4']}:{port}" not in eps:
        eps.append(f"{ts['ipv4']}:{port}")
    lan = get_lan_ipv4()
    if lan and lan != "127.0.0.1" and f"{lan}:{port}" not in eps:
        eps.append(f"{lan}:{port}")
    return eps


def cmd_pair_init(cfg: dict[str, Any], args) -> int:
    import getpass
    import socket
    default_user = getpass.getuser() or socket.gethostname()
    my_name = args.my_name or cfg.get("node_name") or default_user
    my_id = args.my_id or cfg.get("node_id") or f"{my_name.lower()}-{'win11' if os.name == 'nt' else 'linux'}"
    port = int(args.port or cfg.get("agent_port") or 7842)
    secret = cfg.get("cluster_secret") or generate_cluster_secret()

    append_mode = bool(getattr(args, "append", False) or getattr(args, "invite", False))
    universal_invite = bool(getattr(args, "invite", False)) or (
        not args.peer_id and not args.peer_name and not args.peer_ip
    )

    my_endpoints: list[str] = []
    if args.my_ip:
        my_endpoints.append(f"{args.my_ip}:{port}")
    for ep in _detect_local_endpoints(port):
        if ep not in my_endpoints:
            my_endpoints.append(ep)

    existing_peers = dict(cfg.get("peers") or {}) if (append_mode and isinstance(cfg.get("peers"), dict)) else {}

    peer_id = ""
    peer_name = ""
    peer_endpoints: list[str] = []
    if not universal_invite:
        peer_name = args.peer_name or args.peer_id or "peer"
        peer_id = args.peer_id or f"{peer_name.lower()}-peer"
        if args.peer_ip:
            peer_endpoints.append(f"{args.peer_ip}:{port}")
        if peer_id != my_id:
            prev_p = existing_peers.get(peer_id) if isinstance(existing_peers.get(peer_id), dict) else {}
            merged_p_eps = list(peer_endpoints)
            for old_ep in prev_p.get("endpoints") or []:
                if old_ep not in merged_p_eps:
                    merged_p_eps.append(old_ep)
            existing_peers[peer_id] = {
                "name": peer_name,
                "endpoints": merged_p_eps,
                "tailscale_ip": args.peer_ip or prev_p.get("tailscale_ip", ""),
                "port": port,
            }

    cfg["enabled"] = True
    cfg["node_id"] = my_id
    cfg["node_name"] = my_name
    cfg["agent_port"] = port
    cfg["cluster_secret"] = secret
    cfg["peers"] = existing_peers
    if args.coordinator_url is not None:
        cfg["coordinator_url"] = args.coordinator_url
    save_cluster_config(cfg)

    own = load_ownership(cfg)
    if not append_mode:
        own["owner_id"] = my_id
        own["owner_name"] = my_name
        own["transfer_state"] = "idle"
        save_ownership(own)

    ensure_local_agent(cfg)

    if cloud_configured(cfg):
        register_cloud_peer(cfg, node_id=my_id, node_name=my_name, endpoints=my_endpoints, port=port, os_name=cfg.get("os", ""))
        for pid, pinfo in existing_peers.items():
            if isinstance(pinfo, dict) and pinfo.get("endpoints"):
                register_cloud_peer(
                    cfg,
                    node_id=pid,
                    node_name=str(pinfo.get("name") or pid),
                    endpoints=list(pinfo.get("endpoints") or []),
                    port=int(pinfo.get("port") or port),
                    os_name=str(pinfo.get("os") or ""),
                )

    all_peers = dict(existing_peers)
    all_peers[my_id] = {
        "node_id": my_id,
        "name": my_name,
        "endpoints": my_endpoints,
        "port": port,
        "os": cfg.get("os", ""),
    }

    token_payload = {
        "v": 2,
        "cluster_id": cfg["cluster_id"],
        "cluster_secret": secret,
        "coordinator_url": cfg.get("coordinator_url", ""),
        "cloud_coordinator_url": cfg.get("cloud_coordinator_url", ""),
        "cloud_blob_sas_url": cfg.get("cloud_blob_sas_url", ""),
        "cloud_prefix": cfg.get("cloud_prefix", ""),
        "default_allow_console": bool(cfg.get("invite_allow_console", False)),
        "server_jar": cfg.get("server_jar", ""),
        "mc_port": int(cfg.get("mc_port") or 25565),
        "voicechat_port": int(cfg.get("voicechat_port") or 24454),
        "initial_owner_id": own.get("owner_id") or my_id,
        "initial_owner_name": own.get("owner_name") or my_name,
        "epoch": int(own.get("epoch") or 1),
        "peer": {
            "node_id": my_id,
            "name": my_name,
            "endpoints": my_endpoints,
            "port": port,
        },
        "all_peers": all_peers,
        "target": {} if universal_invite else {
            "node_id": peer_id,
            "name": peer_name,
            "endpoints": peer_endpoints,
            "port": port,
        },
    }
    b64 = base64.urlsafe_b64encode(json.dumps(token_payload, separators=(",", ":")).encode("utf-8")).decode("ascii")
    token = f"MCHOST-PAIR-v1:{b64}"

    print("\n========== MULTI-HOST PAIRING READY ==========")
    print(f"This Host:   {my_name} ({my_id})")
    if universal_invite:
        print(f"Invite Type: Universal multi-host invite ({len(all_peers)} known host(s))")
    else:
        print(f"Added Peer:  {peer_name} ({peer_id}) | Total peers: {len(existing_peers)}")
    print(f"Endpoints:   {', '.join(my_endpoints) or 'None detected'}")
    print(f"Owner:       {own.get('owner_name') or my_name} (epoch {own['epoch']})")
    print("\nRun this command on the friend's computer:\n")
    print(f'  mcserver pair-join "{token}"')
    print()
    return 0


def cmd_pair_join(cfg: dict[str, Any], args) -> int:
    raw = str(args.token or "").strip()
    if raw.startswith("MCHOST-PAIR-v1:"):
        raw = raw[len("MCHOST-PAIR-v1:"):]
    try:
        payload = json.loads(base64.urlsafe_b64decode(raw.encode("ascii")).decode("utf-8"))
    except Exception as e:
        print(f"[FAIL] Invalid pairing token: {e}", file=sys.stderr)
        return 1

    token_cid = str(payload.get("cluster_id") or cfg["cluster_id"])
    existing_profs = list_server_profiles()
    if (
        existing_profs
        and cfg.get("enabled")
        and str(cfg.get("cluster_id") or "")
        and str(cfg.get("cluster_id") or "") != token_cid
        and not os.environ.get("MC_SERVER_PROFILE", "").strip()
    ):
        migrate_legacy_root_profile()
        new_slug = set_active_profile_name(token_cid)
        os.environ["MC_SERVER_PROFILE"] = new_slug
        old_name, old_id = cfg.get("node_name"), cfg.get("node_id")
        cfg = load_cluster_config()
        cfg["peers"] = {}
        cfg["profile_name"] = new_slug
        if not args.my_name and old_name:
            cfg["node_name"] = old_name
        if not args.my_id and old_id:
            cfg["node_id"] = old_id
        if not args.port:
            cfg["agent_port"] = allocate_next_agent_port()
        print(f"[INFO] Preserved existing server(s); joining '{token_cid}' as profile '{new_slug}' (agent port {cfg['agent_port']}).")

    target = payload.get("target") or {}
    peer = payload.get("peer") or {}
    port = int(args.port or target.get("port") or cfg.get("agent_port") or 7842)
    my_id = str(args.my_id or target.get("node_id") or cfg["node_id"]).strip()
    my_name = str(args.my_name or target.get("name") or cfg["node_name"]).strip()

    cfg["enabled"] = True
    cfg["cluster_id"] = token_cid
    if not cfg.get("profile_name"):
        cfg["profile_name"] = get_active_profile_name() or _slugify_profile(token_cid)
    cfg["cluster_secret"] = payload["cluster_secret"]
    cfg["coordinator_url"] = payload.get("coordinator_url") or ""
    cfg["cloud_coordinator_url"] = payload.get("cloud_coordinator_url") or ""
    cfg["cloud_blob_sas_url"] = payload.get("cloud_blob_sas_url") or ""
    cfg["cloud_prefix"] = str(payload.get("cloud_prefix") or "").strip("/")
    cfg["node_id"] = my_id
    cfg["node_name"] = my_name
    cfg["agent_port"] = port
    if args.smp_root:
        root = Path(args.smp_root).expanduser()
        cfg["smp_root"] = str(root)
        cfg["server_dir"] = str(root / "server")
        cfg["backups_dir"] = str(root / "backups")
    if "default_allow_console" in payload:
        cfg["allow_console"] = bool(payload["default_allow_console"])
    if payload.get("server_jar"):
        cfg["server_jar"] = str(payload["server_jar"])
    if payload.get("mc_port") is not None:
        cfg["mc_port"] = int(payload["mc_port"])
    if payload.get("voicechat_port") is not None:
        cfg["voicechat_port"] = int(payload["voicechat_port"])

    # Merge existing local peers + primary inviter + all_peers from multi-host token
    cfg["peers"] = dict(cfg.get("peers") or {})
    if peer.get("node_id") and peer["node_id"] != my_id:
        merge_remote_peers(cfg, {peer["node_id"]: peer}, persist=False)
    if isinstance(payload.get("all_peers"), dict):
        merge_remote_peers(cfg, payload["all_peers"], persist=False)
    cfg["peers"].pop(my_id, None)
    save_cluster_config(cfg)
    if os.environ.get("MC_SERVER_PROFILE", "").strip() and cfg.get("profile_name"):
        set_active_profile_name(str(cfg["profile_name"]))

    own = load_ownership(cfg)
    own["cluster_id"] = cfg["cluster_id"]
    own["epoch"] = int(payload.get("epoch") or 1)
    own["owner_id"] = payload["initial_owner_id"]
    own["owner_name"] = payload.get("initial_owner_name") or payload["initial_owner_id"]
    own["mc_state"] = "stopped"
    own["transfer_state"] = "idle"
    save_ownership(own)

    ensure_local_agent(cfg)

    my_endpoints = _detect_local_endpoints(port)
    if cloud_configured(cfg):
        ok_reg, _, cstate = register_cloud_peer(
            cfg,
            node_id=my_id,
            node_name=my_name,
            endpoints=my_endpoints,
            port=port,
            os_name=cfg.get("os", ""),
        )
        if ok_reg and cstate:
            own = load_ownership(cfg)
            own["epoch"] = int(cstate.get("epoch") or own["epoch"])
            if cstate.get("owner_id"):
                own["owner_id"] = cstate["owner_id"]
                own["owner_name"] = cstate.get("owner_name") or cstate["owner_id"]
            save_ownership(own)
            cfg = load_cluster_config()

    print("\n========== MULTI-HOST PAIRING COMPLETE ==========")
    print(f"This Host:   {my_name} ({my_id})")
    print(f"Known Peers: {', '.join(sorted((cfg.get('peers') or {}).keys())) or 'None'}")
    print(f"Owner:       {own['owner_name']} ({own['owner_id']}, epoch {own['epoch']})")
    for pid in sorted((cfg.get("peers") or {}).keys()):
        ok_p, msg_p, _ = query_peer_status(cfg, pid, timeout=4.0)
        print(f"Peer Check ({pid}): {'ONLINE (' + msg_p + ')' if ok_p else 'OFFLINE/UNREACHABLE (' + msg_p + ')'}")
    print("\nNext: run 'mcserver on crossplay' (or 'mcserver on local') whenever you want to host.")
    return 0


def cmd_peers(cfg: dict[str, Any]) -> int:
    if cloud_configured(cfg):
        fetch_cloud_state(cfg)
        cfg = load_cluster_config()
    print("========== CLUSTER HOSTS ==========")
    print(f"  [SELF] {cfg['node_id']} ({cfg['node_name']}, {cfg['os']})")
    peers = cfg.get("peers") or {}
    if not peers:
        print("  (no peers configured yet)")
        return 0
    for pid, pinfo in sorted(peers.items()):
        eps = ", ".join(pinfo.get("endpoints") or []) or "none"
        print(f"  [PEER] {pid} ({pinfo.get('name') or pid}) -> {eps}")
    return 0


def cmd_peer_add(cfg: dict[str, Any], args) -> int:
    pid = str(args.id).strip()
    if not pid or pid == cfg["node_id"]:
        print("[FAIL] Provide a valid peer --id different from this node_id.", file=sys.stderr)
        return 1
    port = int(args.port or cfg.get("agent_port") or 7842)
    name = str(args.name or pid).strip()
    eps: list[str] = []
    for raw_ip in (args.ip or []):
        ep = str(raw_ip).strip()
        if ep:
            eps.append(ep if ":" in ep else f"{ep}:{port}")
    merge_remote_peers(cfg, {pid: {"name": name, "endpoints": eps, "port": port}}, persist=True)
    if cloud_configured(cfg):
        register_cloud_peer(cfg, node_id=pid, node_name=name, endpoints=eps, port=port)
    print(f"[ OK ] Added/updated peer '{pid}' ({name}): {', '.join(eps) or 'no endpoints'}")
    return 0


def cmd_peer_remove(cfg: dict[str, Any], node_id: str) -> int:
    pid = str(node_id or "").strip()
    if not pid:
        print("[FAIL] Usage: mcserver peer-remove <node_id>", file=sys.stderr)
        return 1
    peers = dict(cfg.get("peers") or {})
    existed = pid in peers
    peers.pop(pid, None)
    cfg["peers"] = peers
    save_cluster_config(cfg)
    if cloud_configured(cfg):
        remove_cloud_peer(cfg, pid)
    print(f"[ OK ] Removed peer '{pid}' (local={'removed' if existed else 'not present'}).")
    return 0


def _post_signed_to_peer(cfg: dict[str, Any], secret: str, peer_id: str, path: str, payload: dict[str, Any], timeout: float = 5.0) -> tuple[bool, str]:
    if requests is None:
        return False, "requests missing"
    eps = peer_endpoints(cfg, peer_id)
    if not eps:
        return False, "no endpoints"
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    last_err = "unreachable"
    for ep in eps:
        try:
            hdrs = sign_cluster_headers(secret, "POST", path, body, sender_id=cfg["node_id"])
            hdrs["Content-Type"] = "application/json"
            r = requests.post(f"http://{ep}{path}", data=body, headers=hdrs, timeout=timeout)
            if r.status_code == 200:
                return True, ep
            last_err = f"HTTP {r.status_code}"
        except Exception as e:
            last_err = str(e)
    return False, last_err


def cmd_kick(cfg: dict[str, Any], target_id: str, *, force: bool = False) -> int:
    pid = str(target_id or "").strip()
    if not pid:
        print("[FAIL] Usage: mcserver kick <node_id> [--force]", file=sys.stderr)
        return 1
    if pid == cfg["node_id"]:
        print("[FAIL] Cannot kick yourself. Use 'mcserver leave' to leave the cluster.", file=sys.stderr)
        return 1
    if not cfg.get("enabled") or not cfg.get("cluster_secret"):
        print("[FAIL] Cluster mode is not enabled on this host.", file=sys.stderr)
        return 1

    own = load_ownership(cfg)
    active_owner = str(own.get("owner_id") or "")
    active_epoch = own.get("epoch")
    if cloud_configured(cfg):
        ok_cs, _, cs = fetch_cloud_state(cfg)
        if ok_cs and cs.get("owner_id"):
            active_owner = str(cs.get("owner_id") or "")
            active_epoch = cs.get("epoch") or active_epoch
    if active_owner == pid and not force:
        print(
            f"[FAIL] '{pid}' currently holds active ownership (epoch {active_epoch}).\n"
            "Take hosting back first ('mcserver on' or 'mcserver recover --confirm-peer-offline'), or pass --force.",
            file=sys.stderr,
        )
        return 1

    old_secret = str(cfg.get("cluster_secret") or "")
    new_secret = generate_cluster_secret()
    peers = dict(cfg.get("peers") or {})
    existed = pid in peers
    peers.pop(pid, None)

    rotated_ok: list[str] = []
    rotate_offline: list[str] = []
    for other_id in sorted(peers.keys()):
        ok_r, msg_r = _post_signed_to_peer(
            cfg,
            old_secret,
            other_id,
            "/v1/cluster/rotate-secret",
            {"new_secret": new_secret, "revoked_node_id": pid},
        )
        if ok_r:
            rotated_ok.append(other_id)
        else:
            rotate_offline.append(f"{other_id} ({msg_r})")

    rev = list(cfg.get("revoked_peers") or [])
    if pid not in rev:
        rev.append(pid)

    with cluster_mutex(timeout_seconds=10.0):
        cur_cfg = load_cluster_config()
        cur_peers = dict(cur_cfg.get("peers") or {})
        cur_peers.pop(pid, None)
        cur_cfg["peers"] = cur_peers
        cur_cfg["revoked_peers"] = rev
        cur_cfg["cluster_secret"] = new_secret
        save_cluster_config(cur_cfg)

    if cloud_configured(cfg):
        remove_cloud_peer(cfg, pid)

    print(f"\n[ OK ] Kicked '{pid}' (removed={'yes' if existed else 'not in local peers'}, added to revoked_peers).")
    print("  - Rotated cluster_secret (old tokens/requests from that peer are now rejected!).")
    if rotated_ok:
        print(f"  - Synced new secret to online peers: {', '.join(rotated_ok)}")
    if rotate_offline:
        print(f"  [WARN] Offline trusted peers still hold old secret: {', '.join(rotate_offline)}")
        print("         Run 'mcserver pair-init --invite' and share the new token with those offline friends.")
    if cloud_configured(cfg):
        print("  [ACTION REQUIRED FOR CLOUD MODE]:")
        print("    1. Update Worker secret: cd cloudflare_worker && npx wrangler secret put CLUSTER_SECRET")
        print("       (new secret saved in cluster_config.json -> 'cluster_secret')")
        print("    2. Rotate Azure Container SAS URL so the kicked user's old SAS link expires.")
    print("  - Tailscale: unshare/remove their machine in Tailscale Admin if shared across accounts.")
    return 0


def cmd_leave(cfg: dict[str, Any], *, force_abandon: bool = False) -> int:
    rt = inspect_minecraft_runtime(
        cfg["server_dir"],
        server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
        tmux_session=cfg.get("tmux_session", "mc-cardboard"),
        mc_port=int(cfg.get("mc_port", 25565)),
    )
    if rt["running"]:
        print("[FAIL] Stop Minecraft first ('mcserver off') before leaving the cluster.", file=sys.stderr)
        return 1

    my_id = cfg["node_id"]
    own = load_ownership(cfg)
    peers = dict(cfg.get("peers") or {})
    still_sole_unsynced_owner = bool(cfg.get("enabled") and own.get("owner_id") == my_id and peers)
    if still_sole_unsynced_owner and cloud_configured(cfg):
        ok_cs, _, cs = fetch_cloud_state(cfg)
        if ok_cs:
            c_owner = str(cs.get("owner_id") or "")
            c_mc = str(cs.get("mc_state") or "stopped")
            c_sync = str(cs.get("sync_state") or "")
            if (c_owner and c_owner != my_id) or (c_mc == "stopped" and c_sync == "synced"):
                still_sole_unsynced_owner = False
    if still_sole_unsynced_owner and not force_abandon:
        print(
            "[FAIL] You currently hold active server ownership.\n"
            "Have another friend run 'mcserver on' / 'mcserver handover' first so they have the latest world,\n"
            "or pass --force-abandon if the cluster is shutting down.",
            file=sys.stderr,
        )
        return 1

    secret = str(cfg.get("cluster_secret") or "")
    notified: list[str] = []
    if secret:
        for pid in sorted(peers.keys()):
            ok_l, _ = _post_signed_to_peer(cfg, secret, pid, "/v1/cluster/peer-leave", {"node_id": my_id})
            if ok_l:
                notified.append(pid)
    if cloud_configured(cfg):
        remove_cloud_peer(cfg, my_id)

    with cluster_mutex(timeout_seconds=10.0):
        cur_cfg = load_cluster_config()
        cur_cfg["enabled"] = False
        cur_cfg["cluster_secret"] = ""
        cur_cfg["cloud_coordinator_url"] = ""
        cur_cfg["cloud_blob_sas_url"] = ""
        cur_cfg["coordinator_url"] = ""
        cur_cfg["peers"] = {}
        cur_cfg["revoked_peers"] = []
        save_cluster_config(cur_cfg)

    print(f"\n[ OK ] Left cluster '{cfg.get('cluster_id')}' cleanly.")
    if notified:
        print(f"  - Unregistered from peers: {', '.join(notified)}")
    print("  - Cleared cluster secret & cloud tokens locally (Minecraft world/backups preserved).")
    print("  - Run 'uninstall.sh' (Linux) or 'uninstall.bat' (Windows) anytime if you also want to uninstall mcserver.")
    return 0


# ---------------------------------------------------------------------------
# Native Windows Server Lifecycle Commands
# ---------------------------------------------------------------------------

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


def _prompt_providers() -> list[str] | None:
    if ui_is_live():
        return prompt_providers_tui()
    print("\nSelect crossplay providers:")
    print("  [1] Playit.gg + Tailscale (Recommended default)")
    print("  [2] Playit.gg only")
    print("  [3] Tailscale only (Private friends + UDP Voice Chat)")
    print("  [4] Azure / SSH Relay (requires local relay_ssh config)")
    print("  [5] Full (playit, tailscale, azure)")
    print("  Or type names comma-separated (e.g. playit,tailscale)")
    raw = input("Providers [1 / playit,tailscale]: ").strip() or "1"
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
    return _normalize_providers(toks)


def _prompt_mode_and_providers() -> tuple[str, list[str]] | None:
    if ui_is_live():
        mode = prompt_mode_tui()
        if mode is None:
            return None
        if mode == "local":
            return "local", []
        provs = prompt_providers_tui()
        if provs is None:
            return None
        return "crossplay", provs
    print("\nSelect hosting mode:")
    print("  [1] Local (LAN / localhost)")
    print("  [2] Crossplay (Public / Tailscale / Playit)")
    choice = input("Choose [1/2] (default 1): ").strip() or "1"
    if choice == "1":
        return "local", []
    provs = _prompt_providers()
    if provs is None:
        return None
    return "crossplay", provs


def _print_addresses(cfg: dict[str, Any], providers: list[str], prov_res: dict[str, Any]) -> None:
    mc_port = int(cfg.get("mc_port") or 25565)
    vc_port = int(cfg.get("voicechat_port") or 24454)
    lan = get_lan_ipv4()
    addrs = (prov_res or {}).get("addresses") or {}
    print("\n========== JOINING ADDRESSES ==========")
    print(f"  Local (This PC):   localhost:{mc_port}")
    if lan and lan != "127.0.0.1":
        print(f"  Local LAN:         {lan}:{mc_port}")
    if "playit" in providers:
        playit_ok = bool(((prov_res or {}).get("results") or {}).get("playit", {}).get("ok"))
        pl_disp = (addrs.get("playit") or "Running (check Playit dashboard)") if playit_ok else "Not running (start failed)"
        print(f"  Playit.gg:         {pl_disp}")
    if "tailscale" in providers:
        ts = collect_tailscale_info()
        if ts.get("ipv4"):
            print(f"  Tailscale:         {ts['ipv4']}:{mc_port}")
            print(f"  Voice Chat (TS):   {ts['ipv4']}:{vc_port} (UDP)")
    if "azure" in providers and addrs.get("azure"):
        print(f"  Relay/Azure:       {addrs['azure']}")
    print()


def _rollback_failed_cloud_start(cfg: dict[str, Any]) -> None:
    """Release Cloud 'running' lock cleanly if local Minecraft failed immediately to boot."""
    if not (cfg.get("enabled") and cloud_configured(cfg)):
        return
    try:
        mark_cloud_stopped(cfg)
    except Exception:
        pass
    try:
        with cluster_mutex(timeout_seconds=5.0):
            own = load_ownership(cfg)
            own["mc_state"] = "stopped"
            own["transfer_state"] = "idle"
            save_ownership(own)
    except Exception:
        pass


def cmd_win_on(cfg: dict[str, Any], args: list[str]) -> int:
    skip_backup = False
    clean_args: list[str] = []
    for a in args:
        if a in ("--no-backup", "--skip-backup"):
            skip_backup = True
        else:
            clean_args.append(a)
    args = clean_args

    if not args:
        if not sys.stdin.isatty():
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
                if not sys.stdin.isatty():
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

    if "playit" in providers and has_systemd_playit() and not _systemd_playit_active():
        # Start playit.service directly on the user's TTY because detached mc_agent.py cannot inherit tty_tickets sudo auth
        r_ns = subprocess.run(["sudo", "-n", "systemctl", "start", "playit.service"], capture_output=True, timeout=10, check=False)
        if r_ns.returncode != 0 and sys.stdin.isatty():
            print("[INFO] playit.service requires sudo authentication to start...")
            r_int = subprocess.run(["sudo", "systemctl", "start", "playit.service"], check=False)
            if r_int.returncode == 0:
                for _ in range(10):
                    if _systemd_playit_active():
                        break
                    time.sleep(0.3)

    ok_ag, msg_ag = ensure_local_agent(cfg)
    if not ok_ag:
        print(f"[FAIL] {msg_ag}", file=sys.stderr)
        return 1

    # Fail BEFORE acquiring DO lock or syncing if another server/process already holds this mc_port
    try:
        code_pre, st_pre = _local_get(cfg, "/v1/local/status")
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

    # Enforce single-active-host safety + automatic safe handover if needed, broadcasting busy state during sync/boot
    started_ok = False
    _set_local_operation(cfg, "starting", "Checking cluster lock & peers...")
    try:
        rc_pre = cmd_pre_start(cfg, skip_backup=skip_backup)
        if rc_pre != 0:
            return rc_pre

        _set_local_operation(cfg, "booting", "Starting Minecraft server...")
        if ui_is_live():
            def _start_call() -> tuple[int, dict[str, Any]]:
                return _local_post(cfg, "/v1/local/start", {"mode": mode, "providers": providers}, timeout=200.0)

            def _start_rows(el: float, tick: int) -> list[str]:
                rows = [
                    format_status_row("spin", "Minecraft Server", detect_mc_log_stage(cfg["server_dir"], el), tick=tick),
                ]
                for pname, label in (("playit", "Playit.gg"), ("tailscale", "Tailscale"), ("azure", "Azure Relay")):
                    if pname in providers:
                        rows.append(format_status_row("spin", label, "Connecting...", tick=tick))
                    else:
                        rows.append(format_status_row("skip", label, "Not selected"))
                return rows

            (code, resp), elapsed_s = run_with_live_box(
                f"MC SERVER • STARTING ({cfg['node_name']})",
                _start_call,
                _start_rows,
            )
            if code != 200 or not resp.get("ok"):
                print(f"[FAIL] {resp.get('msg')}", file=sys.stderr)
                _rollback_failed_cloud_start(cfg)
                return 1
            started_ok = True
            prov_res = resp.get("providers") or {}
            print_startup_summary(
                cfg,
                mode,
                providers,
                prov_res,
                resp.get("pid"),
                elapsed_s,
                get_lan_ipv4(),
                collect_tailscale_info() if "tailscale" in providers else {},
            )
            return 0

        print(f"\n========== MCSERVER STARTUP ({cfg['node_name']}) ==========")
        print(f"Cluster: {cfg.get('cluster_id', 'my-smp')} | Mode: {mode} | Providers: {', '.join(providers) if providers else 'None'}")
        print("Starting Minecraft server...")
        code, resp = _local_post(cfg, "/v1/local/start", {"mode": mode, "providers": providers}, timeout=200.0)
        if code != 200 or not resp.get("ok"):
            print(f"[FAIL] {resp.get('msg')}", file=sys.stderr)
            _rollback_failed_cloud_start(cfg)
            return 1
        started_ok = True

        prov_res = resp.get("providers") or {}
        for pname, pres in (prov_res.get("results") or {}).items():
            tag = "[ OK ]" if pres.get("ok") else "[WARN]"
            print(f"  {tag} {pname}: {pres.get('msg')}")

        print(f"[ OK ] Minecraft running (PID {resp.get('pid')})")
        _print_addresses(cfg, providers, prov_res)
        return 0
    finally:
        _set_local_operation(cfg, "idle")
        if not started_ok:
            release_cloud_reservation(cfg)


def _stop_systemd_playit_if_needed() -> bool:
    """Stop active Linux playit.service on the user's TTY when agent's non-interactive sudo couldn't.

    Returns True when no orphaned playit.service remains active.
    """
    if not (has_systemd_playit() and _systemd_playit_active()):
        return True
    r_ns = subprocess.run(["sudo", "-n", "systemctl", "stop", "playit.service"], capture_output=True, timeout=10, check=False)
    if r_ns.returncode != 0 and sys.stdin.isatty():
        print("[INFO] Stopping playit.service requires sudo authentication...")
        subprocess.run(["sudo", "systemctl", "stop", "playit.service"], check=False)
    return not _systemd_playit_active()


def cmd_win_off(cfg: dict[str, Any], *, skip_backup_prompt: bool = False) -> int:
    ok_ag, msg_ag = ensure_local_agent(cfg)
    if not ok_ag:
        print(f"[FAIL] {msg_ag}", file=sys.stderr)
        return 1

    code_st, st = _local_get(cfg, "/v1/local/status")
    was_running = bool(code_st == 200 and (st.get("managed_running") or (st.get("runtime") or {}).get("running")))

    _set_local_operation(cfg, "stopping", "Stopping Minecraft server...")
    try:
        if was_running and ui_is_live():
            def _stop_call() -> tuple[int, dict[str, Any]]:
                return _local_post(cfg, "/v1/local/stop", {}, timeout=200.0)

            def _stop_rows(el: float, tick: int) -> list[str]:
                st_kind = "warn_spin" if el > 20 else "spin"
                msg = "Saving chunks & stopping..." if el <= 20 else "Saving worlds (slow)..."
                return [
                    format_status_row(st_kind, "Minecraft Server", msg, tick=tick),
                    format_status_row("spin", "Providers", "Stopping providers (TS preserved)...", tick=tick),
                ]

            (code, resp), elapsed_stop = run_with_live_box("MC SERVER • SHUTDOWN", _stop_call, _stop_rows)
            if code != 200 or not resp.get("ok"):
                print(f"[FAIL] {resp.get('msg')}", file=sys.stderr)
                _rollback_failed_cloud_start(cfg)
                return 1
            playit_clean = _stop_systemd_playit_if_needed()
            print()
            print(format_status_row("ok", "Minecraft Server", "Saved & stopped safely", f"{elapsed_stop:.2f}s", msg_width=0))
            if playit_clean:
                print(format_status_row("ok", "Providers", "Stopped (personal Tailscale preserved)", msg_width=0))
            else:
                print(format_status_row("warn", "Providers", "playit.service still running (Tailscale preserved)", msg_width=0))
        else:
            if not was_running:
                code, resp = _local_post(cfg, "/v1/local/stop", {}, timeout=60.0)
                if code != 200 or not resp.get("ok"):
                    print(f"[FAIL] {resp.get('msg')}", file=sys.stderr)
                    return 1
                playit_clean = _stop_systemd_playit_if_needed()
                if ui_is_live():
                    print()
                    print(format_status_row("skip", "Minecraft Server", "Already stopped", msg_width=0))
                    if playit_clean:
                        print(format_status_row("ok", "Providers", "Verified clean (Tailscale preserved)", msg_width=0))
                    else:
                        print(format_status_row("warn", "Providers", "playit.service still running (Tailscale preserved)", msg_width=0))
                    print()
                else:
                    if playit_clean:
                        print("\n[INFO] Minecraft is already stopped (providers verified clean; personal Tailscale preserved).")
                    else:
                        print("\n[WARN] Minecraft is already stopped, but playit.service is still running.")
                if cfg.get("enabled") and cloud_configured(cfg):
                    ok_cs, _msg_cs, cs = fetch_cloud_state(cfg)
                    if (
                        ok_cs
                        and str(cs.get("owner_id") or "") == str(cfg.get("node_id") or "")
                        and (str(cs.get("mc_state") or "") == "running" or str(cs.get("sync_state") or "") != "synced")
                    ):
                        print("[INFO] Cloud still marks your session as running/dirty — syncing & releasing Cloud lock...")
                        return cmd_post_stop(cfg)
                return 0

            print("\n========== SHUTDOWN ==========")
            print("Sending graceful save-all + stop to Minecraft...")
            code, resp = _local_post(cfg, "/v1/local/stop", {}, timeout=200.0)
            if code != 200 or not resp.get("ok"):
                print(f"[FAIL] {resp.get('msg')}", file=sys.stderr)
                _rollback_failed_cloud_start(cfg)
                return 1
            playit_clean = _stop_systemd_playit_if_needed()
            if playit_clean:
                print("[ OK ] Minecraft stopped safely & providers cleaned up (personal Tailscale preserved).")
            else:
                print("[WARN] Minecraft stopped safely, but playit.service is still running (personal Tailscale preserved).")

        backup_name = ""
        if was_running and not skip_backup_prompt and os.environ.get("MCSERVER_SKIP_BACKUP_PROMPT", "0") != "1" and sys.stdin.isatty():
            ans = input("Create verified local backup (changes-only)? [y/N] (default N): ").strip().upper() or "N"
            if ans == "Y":
                print("Creating verified backup...")
                b_code, b_resp = _local_post(cfg, "/v1/local/backup", {"mode": "diff"}, timeout=600.0)
                if b_code == 200 and b_resp.get("ok"):
                    backup_name = str(b_resp.get("name") or "")
                    if backup_name:
                        print(f"[ OK ] Verified backup created: {backup_name}")
                    else:
                        print(f"[ OK ] {b_resp.get('msg') or 'No changes since last Full backup.'}")
                else:
                    print(f"[WARN] Backup failed: {b_resp.get('msg')}")

        if was_running:
            rc_post = cmd_post_stop(cfg)
            if rc_post != 0:
                return rc_post
        return 0
    finally:
        _set_local_operation(cfg, "idle")


def cmd_win_backup(cfg: dict[str, Any], rest: list[str] | None = None) -> int:
    args_list = list(rest or [])
    mode = "diff"
    if len(args_list) == 1 and args_list[0].lower() in ("all", "--all", "full", "--full"):
        mode = "full"
    elif args_list:
        print("[FAIL] Usage: mcserver backup [all]", file=sys.stderr)
        return 2

    rt = inspect_minecraft_runtime(
        cfg["server_dir"],
        server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
        tmux_session=cfg.get("tmux_session", "mc-cardboard"),
        mc_port=int(cfg.get("mc_port", 25565)),
    )
    if rt["running"]:
        print("[FAIL] Minecraft is currently running. Run 'mcserver off' first for a consistent backup.", file=sys.stderr)
        return 1
    if not ui_is_live():
        lbl_hdr = "FULL BACKUP" if mode == "full" else "INCREMENTAL BACKUP"
        print(f"\n========== {lbl_hdr} ==========")
    res, bkp_s = run_with_progress_box(
        "MC SERVER • FULL BACKUP" if mode == "full" else "MC SERVER • BACKUP",
        lambda cb: backup_manager.create_smart_backup(
            cfg["server_dir"],
            cfg["backups_dir"],
            mode=mode,
            keep=int(cfg.get("backup_retention", 10)),
            progress_cb=cb,
        ),
        label="Full Archive" if mode == "full" else "Diff Archive",
    )
    kind = str(res.get("kind") or "")
    arc = res.get("archive")
    if kind == "unchanged":
        msg = str(res.get("msg") or "No changes since last Full backup.")
        print(format_status_row("skip", "Backup Skipped", msg, f"{bkp_s:.2f}s", msg_width=0) if ui_is_live() else f"[ OK ] {msg}")
        return 0
    arc_name = Path(arc).name if arc else "-"
    detail = res.get("msg") or arc_name
    print(format_status_row("ok", "Backup Verified", detail, f"{bkp_s:.2f}s", msg_width=0) if ui_is_live() else f"[ OK ] Verified backup: {detail}")
    return 0


def cmd_win_restore(cfg: dict[str, Any], rest: list[str]) -> int:
    rt = inspect_minecraft_runtime(
        cfg["server_dir"],
        server_jar=cfg.get("server_jar", "server.jar"),
        tmux_session=cfg.get("tmux_session", ""),
        mc_port=int(cfg.get("mc_port", 25565)),
    )
    if rt["running"]:
        print("[FAIL] Stop Minecraft first ('mcserver off') before restoring a backup.", file=sys.stderr)
        return 1

    archives = backup_manager.list_tar_backups(cfg["backups_dir"], include_delta=True)
    if not archives:
        print(f"[FAIL] No verified backups found in {cfg['backups_dir']}", file=sys.stderr)
        return 1

    target: Path | None = None
    if rest:
        sel = rest[0].strip()
        if sel.isdigit() and 1 <= int(sel) <= len(archives):
            target = Path(archives[int(sel) - 1]["path"])
        else:
            cand = Path(sel).expanduser()
            target = cand if cand.is_file() else (Path(cfg["backups_dir"]).expanduser() / sel)
    else:
        if not sys.stdin.isatty():
            print("Usage: mcserver restore <backup.tar.gz | index>", file=sys.stderr)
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
            print(f"  [{idx:2d}] [{kind_lbl}] {arc['name']} ({arc['size_mb']} MB, {badge}{extra})")
        pick = input("Choose backup number to restore (or Enter to cancel): ").strip()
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

    if not ui_is_live():
        print(f"[INFO] Verifying & restoring {target.name} into {cfg['server_dir']}...")
    try:
        (ok_res, res_msg), rst_s = run_with_progress_box(
            "MC SERVER • RESTORE",
            lambda cb: backup_manager.restore_tar_backup(target, cfg["server_dir"], progress_cb=cb),
            label="Verify & Restore",
        )
    except Exception as e:
        print(f"[FAIL] Restore aborted safely (previous files preserved): {e}", file=sys.stderr)
        return 1
    if not ok_res:
        print(f"[FAIL] Restore aborted safely: {res_msg}", file=sys.stderr)
        return 1
    print(format_status_row("ok", "Restore Complete", target.name, f"{rst_s:.2f}s", msg_width=0) if ui_is_live() else f"[ OK ] Restored backup '{target.name}'.")
    return 0


def _build_console_child_cmd(cfg: dict[str, Any], *, server_override: str = "") -> tuple[list[str], dict[str, str]]:
    py_exe = sys.executable
    if os.name == "nt" and py_exe.lower().endswith("pythonw.exe"):
        pe = Path(py_exe).with_name("python.exe")
        if pe.is_file():
            py_exe = str(pe)
    cmd = [py_exe, str(Path(__file__).resolve())]
    prof_name = str(server_override or cfg.get("profile_name") or "").strip()
    if prof_name and find_profile(prof_name):
        cmd.extend(["--server", prof_name])
    cmd.extend(["console", "--inline", "--pause-on-stop"])
    env = os.environ.copy()
    env["MC_CLUSTER_STATE_DIR"] = str(get_cluster_state_dir().resolve())
    return cmd, env


def _open_console_window(cfg: dict[str, Any], *, server_override: str = "") -> tuple[bool, str]:
    title = f"Minecraft Console ({cfg.get('cluster_id') or cfg.get('profile_name') or 'mcserver'})"
    child_cmd, child_env = _build_console_child_cmd(cfg, server_override=server_override)

    if os.name == "nt":
        try:
            cflags = getattr(subprocess, "CREATE_NEW_CONSOLE", 0x00000010)
            subprocess.Popen(
                child_cmd,
                cwd=str(Path(__file__).resolve().parent),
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
        exe = shutil.which(bin_name)
        if not exe:
            continue
        try:
            proc = subprocess.Popen(
                [exe, *extra_args],
                cwd=str(Path(__file__).resolve().parent),
                env=child_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            time.sleep(0.2)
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
    if not is_console_allowed(cfg):
        print("[FAIL] Console access is disabled on this host.", file=sys.stderr)
        return 1
    if not _agent_alive(cfg):
        print("[FAIL] Minecraft server agent is not running.", file=sys.stderr)
        return 1
    code, st = _local_get(cfg, "/v1/local/console/logs?n=150")
    if code != 200 or not st.get("running"):
        print("[FAIL] Minecraft server is not running.", file=sys.stderr)
        return 1

    has_gui = (os.name == "nt") or bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    want_window = (not inline) and (force_window or (has_gui and sys.stdin.isatty() and sys.stdout.isatty()))
    if want_window:
        ok_win, msg_win = _open_console_window(cfg, server_override=server_override)
        if ok_win:
            print("[ OK ] Opened Minecraft console in a new window (close or '.detach' anytime — server stays running).")
            return 0
        print(f"[WARN] Could not open separate console window ({msg_win}); attaching inline.")

    if os.name == "nt":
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
    if sys.stdin.isatty() and sys.stdout.isatty():
        try:
            import readline as _rl

            rl = _rl
            rl.set_history_length(500)
            hist_path = get_cluster_state_dir() / "console_history.txt"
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
                sys.stdout.write("\r\x1b[2K")
                for ln in lines:
                    sys.stdout.write(ln + "\n")
                sys.stdout.write(f"> {buf}")
                sys.stdout.flush()
            else:
                for ln in lines:
                    print(ln, flush=True)

    def _poll() -> None:
        nonlocal seen
        while not stop_evt.is_set():
            try:
                c, d = _local_get(cfg, "/v1/local/console/logs?n=150", timeout=2.5)
                if c != 200 or not d.get("running"):
                    _emit_lines(["", "[INFO] Minecraft server stopped."])
                    server_stopped_evt.set()
                    stop_evt.set()
                    break
                cur = list(d.get("logs") or [])
                # Find overlap suffix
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
                line = sys.stdin.readline()
                if not line:
                    break
            cmd = line.strip()
            if cmd == ".detach":
                break
            if cmd:
                _local_post(cfg, "/v1/local/console/send", {"cmd": cmd}, timeout=5.0)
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
    if pause_on_stop and server_stopped_evt.is_set() and sys.stdin.isatty():
        try:
            input("\nPress Enter to close console window...")
        except Exception:
            pass
    else:
        print("\nDetached from console (server continues running).")
    return 0


# ---------------------------------------------------------------------------
# Status (Unified Cluster + Local Status)
# ---------------------------------------------------------------------------

def _get_playit_live_status(cfg: dict[str, Any]) -> tuple[bool, str]:
    saved = str((cfg.get("providers") or {}).get("playit_address") or "").strip()
    if has_systemd_playit():
        active = _systemd_playit_active()
        addr = _query_systemd_playit_address(saved) if active else saved
        return active, addr
    if _agent_alive(cfg):
        code, st = _local_get(cfg, "/v1/local/status", timeout=2.0)
        if code == 200 and isinstance(st, dict):
            ps = st.get("providers_status") or {}
            return bool(ps.get("playit_running")), str(ps.get("playit_address") or saved).strip()
    return False, saved


def cmd_status(cfg: dict[str, Any], *, brief: bool = False) -> int:
    own = load_ownership(cfg)
    rt = inspect_minecraft_runtime(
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
        if cloud_configured(cfg):
            ok_cs, msg_cs, cstate = fetch_cloud_state(cfg)
            if ok_cs:
                print(f"  Cloud Lock (CF DO):  owner={cstate.get('owner_id') or '-'}, mc={cstate.get('mc_state')}, sync={cstate.get('sync_state')}, epoch={cstate.get('epoch')}")
                pstart = cstate.get("pending_start")
                if isinstance(pstart, dict) and pstart.get("node_id"):
                    print(f"  Cloud Lease:         {pstart.get('node_name') or pstart.get('node_id')} ({pstart.get('detail') or pstart.get('phase')})")
            else:
                print(f"  Cloud Lock (CF DO):  UNREACHABLE ({msg_cs})")
        for pid, ok_p, msg_p, pdata in query_peers_parallel(cfg, timeout=(1.5, 4.0)):
            if ok_p:
                pr = pdata.get("runtime") or {}
                po = pdata.get("ownership") or {}
                op = pdata.get("active_operation") or {}
                op_s = str(op.get("state") or "idle").lower()
                extra_op = f", op={op_s}:{op.get('detail') or op_s} ({_format_op_elapsed(op.get('elapsed_s'))})" if op_s not in ("", "idle") else ""
                print(f"  Peer ({pid}):   ONLINE (mc_running={pr.get('running')}, owner={po.get('owner_id')}, epoch={po.get('epoch')}{extra_op})")
            else:
                print(f"  Peer ({pid}):   UNREACHABLE ({msg_p})")
        return 0

    if ui_is_live():
        ts = collect_tailscale_info() if (platform.system() == "Windows" or cfg.get("portable_cli")) else None
        pl_running, pl_addr = _get_playit_live_status(cfg) if ts is not None else (None, None)
        cstate = fetch_cloud_state(cfg) if (cfg.get("enabled") and cloud_configured(cfg)) else None
        peer_rows = query_peers_parallel(cfg, timeout=(1.5, 4.0)) if cfg.get("enabled") else []
        print_status_box(cfg, own, rt, ts, cstate, peer_rows, playit_running=pl_running, playit_address=pl_addr)
        return 0

    print("========== MCSERVER STATUS ==========")
    print(f"Host:                  {cfg['node_name']} ({cfg['node_id']}, {cfg['os']})")
    print(f"Server Directory:      {cfg['server_dir']}")
    print(f"Minecraft Server:      {'Running' if rt['running'] else 'Stopped'}")
    print(f"Cluster Mode:          {'Enabled' if cfg.get('enabled') else 'Standalone'}")
    print(f"Active Owner:          {own.get('owner_name')} ({own.get('owner_id')}, epoch {own.get('epoch')})")
    print(f"Transfer State:        {own.get('transfer_state')}")
    print(f"Last Backup:           {own.get('last_backup_file') or 'None recorded'}")
    ts: dict[str, Any] | None = None
    pl_running: bool | None = None
    pl_addr: str | None = None
    if platform.system() == "Windows" or cfg.get("portable_cli"):
        ts = collect_tailscale_info()
        pl_running, pl_addr = _get_playit_live_status(cfg)

    cstate = fetch_cloud_state(cfg) if (cfg.get("enabled") and cloud_configured(cfg)) else None
    peer_rows = query_peers_parallel(cfg, timeout=(1.5, 4.0)) if cfg.get("enabled") else []
    active_host = resolve_active_host_info(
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
        elif "playit" not in h_provs and not active_host["is_self"] and active_host.get("reachable"):
            print("  Join (Playit.gg):    Not active on host (Tailscale only)")
        if h_addrs.get("tailscale"):
            print(f"  Join (Tailscale):    {h_addrs['tailscale']}")
        if h_addrs.get("voicechat_tailscale"):
            print(f"  Voice Chat (TS):     {h_addrs['voicechat_tailscale']}")
        if h_addrs.get("azure"):
            print(f"  Join (Azure):        {h_addrs['azure']}")
        if active_host["is_self"] and h_addrs.get("lan"):
            print(f"  Local / LAN:         {h_addrs.get('local') or ('localhost:' + str(cfg['mc_port']))}  |  {h_addrs['lan']}")

    print()
    print("LOCAL PORTS (THIS PC)")
    print(f"  Java TCP {cfg['mc_port']}:      {'listening' if rt['tcp_port_open'] else 'not listening'}")
    print(f"  VoiceChat UDP {cfg['voicechat_port']}: {'listening' if rt['udp_voicechat_open'] else 'not listening'}")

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
                pstart = cs.get("pending_start")
                if isinstance(pstart, dict) and pstart.get("node_id"):
                    print(f"  Cloud Lease:         {pstart.get('node_name') or pstart.get('node_id')} ({pstart.get('detail') or pstart.get('phase')})")
            else:
                print(f"  Cloud Status:        UNREACHABLE ({msg_cs})")
        print()
        print("PEERS")
        for pid, ok_p, msg_p, pdata in peer_rows:
            if ok_p:
                pr = pdata.get("runtime") or {}
                po = pdata.get("ownership") or {}
                op = pdata.get("active_operation") or {}
                op_s = str(op.get("state") or "idle").lower()
                if op_s not in ("", "idle") and not pr.get("running"):
                    op_lbl = f"SYNCING/STARTING ({op.get('detail') or op_s}, {_format_op_elapsed(op.get('elapsed_s'))})"
                    print(f"  {pid}: {op_lbl} | owner={po.get('owner_id')} @ epoch {po.get('epoch')}")
                else:
                    print(f"  {pid}: ONLINE | MC={'running' if pr.get('running') else 'stopped'} | owner={po.get('owner_id')} @ epoch {po.get('epoch')}")
                addrs = po.get("joining_addresses") or {}
                if addrs:
                    print(f"    Active addresses: {addrs}")
            else:
                print(f"  {pid}: UNREACHABLE ({msg_p})")
    return 0


def _profile_running(p_cfg: dict[str, Any]) -> bool:
    rt = inspect_minecraft_runtime(
        str(p_cfg.get("server_dir") or ""),
        server_jar=str(p_cfg.get("server_jar") or "fabric-server-launch.jar"),
        tmux_session=str(p_cfg.get("tmux_session") or ""),
        mc_port=int(p_cfg.get("mc_port") or 25565),
    )
    return bool(rt.get("running"))


def cmd_servers() -> int:
    profs = list_server_profiles()
    if not profs:
        print("No server profiles configured yet. Run 'mcserver setup' (or 'mcserver pair-join \"<token>\"').")
        return 0

    rows: list[tuple[bool, str, str, bool, bool, int, int, str]] = []
    for item in profs:
        pcfg = item.get("config") or {}
        ag_port = int(pcfg.get("agent_port") or 7842)
        mc_port = int(pcfg.get("mc_port") or 25565)
        running = _profile_running(pcfg) if pcfg.get("server_dir") else False
        up, _ = _ping_agent(ag_port)
        rows.append((
            bool(item.get("active")),
            str(item["profile"]),
            str(pcfg.get("cluster_id") or "-"),
            running,
            up,
            mc_port,
            ag_port,
            str(pcfg.get("server_dir") or ""),
        ))

    if not ui_is_live():
        print("========== SERVER PROFILES ==========")
        for active, slug, cid, running, ag_up, mc_p, ag_p, sdir in rows:
            mark = "*" if active else " "
            mc_s = "Running" if running else "Stopped"
            ag_s = f"up:{ag_p}" if ag_up else f"off:{ag_p}"
            print(f"  {mark} {slug:<20} cluster={cid:<18} mc={mc_s:<8} agent={ag_s:<10} port={mc_p} dir={sdir}")
        return 0

    box_rows: list[str] = []
    for active, slug, cid, running, ag_up, mc_p, ag_p, sdir in rows:
        mark = f"{GREEN}*{RESET}" if active else f"{DIM} {RESET}"
        mc_col = f"{GREEN}Running{RESET}" if running else f"{DIM}Stopped{RESET}"
        ag_col = f"{GREEN}:{ag_p}{RESET}" if ag_up else f"{DIM}off:{ag_p}{RESET}"
        box_rows.append(
            f"  {mark} {CYAN if active else BOLD}{slug:<18}{RESET}  cluster={cid:<16}  MC={mc_col}  Agent={ag_col}  TCP:{mc_p}"
        )
        box_rows.append(f"      {DIM}{sdir}{RESET}")
    print()
    for ln in box_lines("MCSERVER PROFILES", box_rows, width=96):
        print(ln)
    print()
    return 0


def cmd_use(rest: list[str]) -> int:
    if len(rest) > 1:
        print("[FAIL] Usage: mcserver use <profile>", file=sys.stderr)
        return 2
    profs = list_server_profiles()
    if not profs:
        print("[FAIL] No server profiles configured yet. Run 'mcserver setup' first.", file=sys.stderr)
        return 1
    target = rest[0].strip() if rest else ""
    if not target:
        if not sys.stdin.isatty():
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
    ok, msg, new_cfg = select_server_profile(target)
    if not ok:
        print(f"[FAIL] {msg}", file=sys.stderr)
        return 1
    print(f"[ OK ] {msg} ({new_cfg['server_dir']}, agent port {new_cfg['agent_port']})")
    return 0


def cmd_server_remove(rest: list[str]) -> int:
    if len(rest) != 1 or not rest[0].strip():
        print("[FAIL] Usage: mcserver server-remove <profile>", file=sys.stderr)
        return 2
    target = rest[0].strip()
    hit = find_profile(target)
    hit_token: str | None = None
    if hit and hit.get("state_dir"):
        try:
            hit_token = get_or_create_local_token(Path(hit["state_dir"]))
        except Exception:
            hit_token = None
    ok, msg = remove_server_profile(target, running_check_fn=_profile_running)
    if ok and hit:
        hcfg = hit.get("config") or {}
        if hcfg and _agent_alive_dir(hcfg, Path(hit["state_dir"])):
            try:
                _local_post(hcfg, "/v1/local/agent-shutdown", {}, timeout=2.0, token=hit_token)
            except Exception:
                pass
    print(f"[{' OK ' if ok else 'FAIL'}] {msg}", file=(sys.stdout if ok else sys.stderr))
    return 0 if ok else 1


def _agent_alive_dir(cfg: dict[str, Any], state_dir: Path) -> bool:
    port = int(cfg.get("agent_port") or 7842)
    up, data = _ping_agent(port)
    if not up:
        return False
    pdir = str(data.get("state_dir") or "").strip()
    if pdir:
        try:
            return Path(pdir).resolve() == state_dir.resolve()
        except OSError:
            pass
    return False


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
    finally:
        if prev_state_env is None:
            os.environ.pop("MC_CLUSTER_STATE_DIR", None)
        else:
            os.environ["MC_CLUSTER_STATE_DIR"] = prev_state_env
        if prev_prof_env is None:
            os.environ.pop("MC_SERVER_PROFILE", None)
        else:
            os.environ["MC_SERVER_PROFILE"] = prev_prof_env


def _dispatch_main(args: list[str], *, server_override: str = "") -> int:
    cfg = load_cluster_config()

    if not args or args[0] in ("help", "-h", "--help"):
        print_win_help(cfg)
        return 0

    cmd = args[0].lower()
    rest = args[1:]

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
        p.add_argument("--cloud-sas", default="")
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
            cloud_sas=ns.cloud_sas,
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
        return cmd_pair_init(cfg, p.parse_args(rest))
    if cmd == "peers":
        return cmd_peers(cfg)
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
    if cmd == "leave":
        return cmd_leave(cfg, force_abandon=("--force-abandon" in rest))
    if cmd == "pair-join":
        p = argparse.ArgumentParser()
        p.add_argument("token")
        p.add_argument("--my-id", default="")
        p.add_argument("--my-name", default="")
        p.add_argument("--smp-root", default="")
        p.add_argument("--port", type=int, default=0)
        return cmd_pair_join(cfg, p.parse_args(rest))
    if cmd in ("sync-push", "cloud-seed"):
        rt = inspect_minecraft_runtime(
            cfg["server_dir"],
            server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
            tmux_session=cfg.get("tmux_session", "mc-cardboard"),
            mc_port=int(cfg.get("mc_port", 25565)),
        )
        if rt["running"]:
            print("[FAIL] Stop Minecraft first before pushing to Cloud.", file=sys.stderr)
            return 1
        if not cloud_configured(cfg):
            print("[FAIL] Cloud coordinator/storage is not configured.", file=sys.stderr)
            return 1
        ok_cs, msg_cs, cstate = fetch_cloud_state(cfg)
        if not ok_cs:
            print(f"[FAIL] Cloud coordinator unreachable: {msg_cs}", file=sys.stderr)
            return 1
        c_owner = str(cstate.get("owner_id") or "")
        if c_owner and c_owner != cfg["node_id"] and cstate.get("mc_state") == "running":
            print(f"[FAIL] Refused: {c_owner} is currently running Minecraft.", file=sys.stderr)
            return 1
        if c_owner and c_owner != cfg["node_id"] and cstate.get("sync_state") == "synced" and "--force-seed" not in rest:
            print(f"[FAIL] Cloud already holds synced state from '{c_owner}'. Use 'mcserver on' to pull, or '--force-seed' if you are intentionally seeding.", file=sys.stderr)
            return 1
        _set_local_operation(cfg, "pushing_cloud", "Pushing server state to Cloud")
        try:
            ok_p, msg_p, cstate2 = push_server_to_cloud(
                cfg,
                progress_cb=lambda pct, m: print(f"  [{pct:3d}%] {m}", flush=True),
            )
        finally:
            _set_local_operation(cfg, "idle")
        if not ok_p:
            print(f"[FAIL] {msg_p}", file=sys.stderr)
            return 1
        with cluster_mutex(timeout_seconds=10.0):
            own = load_ownership(cfg)
            own["epoch"] = int(cstate2.get("epoch") or own.get("epoch") or 1)
            own["owner_id"] = cfg["node_id"]
            own["owner_name"] = cfg["node_name"]
            own["mc_state"] = "stopped"
            own["last_manifest_sha256"] = str(cstate2.get("manifest_sha256") or "")
            save_ownership(own)
        print(f"[ OK ] {msg_p}")
        return 0
    if cmd == "cloud-cleanup":
        p = argparse.ArgumentParser()
        p.add_argument("--keep", type=int, default=5)
        p.add_argument("--dry-run", action="store_true")
        ns = p.parse_args(rest)
        ok_c, msg_c, _ = cleanup_cloud_storage(
            cfg,
            keep_manifests=ns.keep,
            dry_run=ns.dry_run,
            progress_cb=lambda pct, m: print(f"  [{pct:3d}%] {m}", flush=True),
        )
        print(f"[{' OK ' if ok_c else 'FAIL'}] {msg_c}", file=(sys.stdout if ok_c else sys.stderr))
        return 0 if ok_c else 1
    if cmd == "handover":
        ensure_local_agent(cfg)
        ok, msg, _ = perform_handover_to_me(cfg, progress_cb=lambda pct, m: print(f"  [{pct:3d}%] {m}", flush=True))
        print(f"[{' OK ' if ok else 'FAIL'}] {msg}")
        return 0 if ok else 1
    if cmd == "recover":
        ok, msg, _ = recover_ownership(cfg, confirm_peer_offline=("--confirm-peer-offline" in rest))
        print(f"[{' OK ' if ok else 'FAIL'}] {msg}")
        return 0 if ok else 1
    if cmd == "agent":
        sub = rest[0].lower() if rest else "status"
        if sub == "start":
            ok, msg = ensure_local_agent(cfg)
            print(f"[{' OK ' if ok else 'FAIL'}] {msg}")
            return 0 if ok else 1
        alive = _agent_alive(cfg)
        print(f"MC Host Agent: {'running' if alive else 'stopped'} (port {cfg.get('agent_port', 7842)})")
        return 0 if alive else 1

    # Full native server lifecycle commands (used on Windows, or directly via mc_cli.py)
    if cmd in ("on", "start"):
        return cmd_win_on(cfg, rest)
    if cmd in ("off", "shutdown", "stop"):
        return cmd_win_off(cfg)
    if cmd == "restart":
        code_st, st = _local_get(cfg, "/v1/local/status") if _agent_alive(cfg) else (500, {})
        provs = ((st.get("ownership") or {}).get("active_providers")) or []
        rc = cmd_win_off(cfg, skip_backup_prompt=True)
        if rc != 0:
            return rc
        return cmd_win_on(cfg, ["crossplay"] + provs if provs else ["local"])
    if cmd == "full" and rest and rest[0].lower() == "restart":
        code_st, st = _local_get(cfg, "/v1/local/status") if _agent_alive(cfg) else (500, {})
        provs = ((st.get("ownership") or {}).get("active_providers")) or []
        rc = cmd_win_off(cfg, skip_backup_prompt=True)
        if rc != 0:
            return rc
        return cmd_win_on(cfg, ["crossplay"] + provs if provs else ["local"])
    if cmd == "status":
        return cmd_status(cfg, brief=False)
    if cmd == "backup":
        return cmd_win_backup(cfg, rest)
    if cmd == "restore":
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
