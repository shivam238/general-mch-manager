"""Cluster lock hooks, pre-start/post-stop orchestration, and Cloud push helpers."""
from __future__ import annotations

import atexit
import json
import os
import sys
import threading
from pathlib import Path
from typing import Any

from utils.backup_manager import get_world_dirs


def _primary_world_dir(server_dir: str | Path) -> Path:
    srv_p = Path(server_dir).expanduser()
    wdirs = get_world_dirs(srv_p)
    return srv_p / (wdirs[0] if wdirs else "world")


def _cli():
    mod = sys.modules.get("mc_cli")
    if mod is None:
        import mc_cli as mod  # pragma: no cover
    return mod


def _format_op_elapsed(elapsed_s: Any) -> str:
    try:
        sec = max(0, int(elapsed_s or 0))
    except (TypeError, ValueError):
        sec = 0
    return f"{sec // 60}m {sec % 60}s" if sec >= 60 else f"{sec}s"


def _check_any_peer_mc_running(cfg: dict[str, Any], *, skip_peer_poll: str = "") -> tuple[bool, str]:
    """Check all configured peers in parallel to fail-closed if any peer is running Minecraft."""
    c = _cli()
    my_id = str(cfg.get("node_id") or "")
    check_ids = [
        pid for pid in (cfg.get("peers") or {}).keys()
        if pid != my_id and pid != skip_peer_poll
    ]
    if not check_ids:
        return True, ""
    for pid, ok_p, _, pdata in c.query_peers_parallel(cfg, check_ids, timeout=2.5):
        if ok_p and (pdata.get("runtime") or {}).get("running"):
            return False, f"Fail-closed: peer '{pid}' reports Minecraft is running!"
    return True, ""


_op_hb_lock = threading.Lock()
_op_hb_stop: threading.Event | None = None
_op_hb_thread: threading.Thread | None = None
_op_hb_cfg: dict[str, Any] | None = None


def _stop_local_op_heartbeat() -> None:
    global _op_hb_stop, _op_hb_thread
    with _op_hb_lock:
        ev = _op_hb_stop
        _op_hb_stop = None
        _op_hb_thread = None
    if ev is not None:
        ev.set()


def _post_local_operation_once(cfg: dict[str, Any], state: str, detail: str, ttl_s: float) -> None:
    try:
        _cli()._local_post(
            cfg,
            "/v1/local/operation",
            {"state": state, "detail": detail, "ttl_s": ttl_s, "owner_pid": os.getpid()},
            timeout=2.5,
        )
    except Exception:
        pass


def _cleanup_op_on_exit() -> None:
    cfg = _op_hb_cfg
    has_active = _op_hb_stop is not None
    _stop_local_op_heartbeat()
    if has_active and cfg is not None:
        _post_local_operation_once(cfg, "idle", "", 25.0)


atexit.register(_cleanup_op_on_exit)


def _set_local_operation(cfg: dict[str, Any], state: str, detail: str = "", ttl_s: int = 25) -> None:
    global _op_hb_stop, _op_hb_thread, _op_hb_cfg
    norm_state = str(state or "idle").strip().lower() or "idle"
    _stop_local_op_heartbeat()
    eff_ttl = max(5.0, min(120.0, float(ttl_s or 25)))
    _post_local_operation_once(cfg, norm_state, detail, eff_ttl)
    if norm_state == "idle":
        _op_hb_cfg = None
        return

    stop_evt = threading.Event()
    interval = max(2.0, min(8.0, eff_ttl / 3.0))

    def _renew_loop() -> None:
        while not stop_evt.wait(interval):
            _post_local_operation_once(cfg, norm_state, detail, eff_ttl)

    th = threading.Thread(target=_renew_loop, daemon=True)
    with _op_hb_lock:
        _op_hb_cfg = cfg
        _op_hb_stop = stop_evt
        _op_hb_thread = th
    th.start()


def _check_peer_active_operations(cfg: dict[str, Any], *, skip_peer_poll: str = "") -> tuple[bool, str]:
    peers = cfg.get("peers") or {}
    if not peers:
        return True, ""
    for pid, ok_p, _msg_p, pdata in _cli().query_peers_parallel(cfg, timeout=(1.5, 3.0)):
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
    from utils.sync_manifest import recover_incomplete_sync_rollbacks
    if cfg.get("server_dir"):
        ok_rec, msg_rec = recover_incomplete_sync_rollbacks(cfg["server_dir"])
        if not ok_rec:
            print(f"[FAIL] {msg_rec}", file=sys.stderr)
            return 1
        if msg_rec:
            print(f"[WARN] {msg_rec}")
    if not cfg.get("enabled"):
        return 0
    c = _cli()
    c.ensure_local_agent(cfg)
    ok_busy, msg_busy = _check_peer_active_operations(cfg)
    if not ok_busy:
        print(f"[FAIL] {msg_busy}", file=sys.stderr)
        return 1
    own = c.load_ownership(cfg)
    rt = c.inspect_minecraft_runtime(
        cfg["server_dir"],
        server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
        tmux_session=cfg.get("tmux_session", "mc-cardboard"),
        mc_port=int(cfg.get("mc_port", 25565)),
    )

    if c.cloud_configured(cfg):
        from utils.handover import finalize_pending_cloud_commit
        ok_pc, msg_pc, _ = finalize_pending_cloud_commit(cfg)
        if not ok_pc:
            print(f"[FAIL] Fail-closed: pending Cloud ownership update failed ({msg_pc})", file=sys.stderr)
            return 1
        ok_cs, msg_cs, cstate = c.fetch_cloud_state(cfg)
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
        reserved_cloud_lease = False
        set_local_op = False
        lock_acquired = False

        try:
            if c_epoch > 0 and c_owner and c_owner != my_id:
                if c_mc_state == "running":
                    if no_handover:
                        print(f"[FAIL] Minecraft is running on {c_owner_name} ({c_owner}).", file=sys.stderr)
                        return 1
                    c._set_local_operation(cfg, "handover", f"Handover from {c_owner_name}")
                    set_local_op = True
                    ok_rsv, msg_rsv, _ = c.reserve_cloud_start(cfg, phase="handover", detail=f"Live handover from {c_owner_name}")
                    if not ok_rsv:
                        print(f"[FAIL] {msg_rsv}", file=sys.stderr)
                        return 1
                    reserved_cloud_lease = True
                    if not c.ui_is_live():
                        print(f"[INFO] Minecraft is currently running on {c_owner_name} ({c_owner}). Starting safe live handover...")
                    (ok_h, msg_h, new_own), _ = c.run_with_progress_box(
                        f"MC SERVER • HANDOVER ({c_owner_name} -> {cfg['node_name']})",
                        lambda cb: c.perform_handover_to_me(
                            cfg,
                            expected_owner_id=c_owner,
                            expected_cloud_epoch=c_epoch,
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
                    if new_own.get("epoch"):
                        c_epoch = int(new_own["epoch"])
                    skip_peer_poll = c_owner
                    print(c.format_status_row("ok", "Live Handover", msg_h, msg_width=0) if c.ui_is_live() else f"[ OK ] {msg_h}")
                elif c_sync_state != "synced" or not c_manifest:
                    ok_p, _, _ = c.query_peer_status(cfg, c_owner, timeout=4.0)
                    if ok_p and not no_handover:
                        c._set_local_operation(cfg, "handover", f"Direct handover from {c_owner_name}")
                        set_local_op = True
                        ok_rsv, msg_rsv, _ = c.reserve_cloud_start(cfg, phase="handover", detail=f"Direct handover from {c_owner_name}")
                        if not ok_rsv:
                            print(f"[FAIL] {msg_rsv}", file=sys.stderr)
                            return 1
                        reserved_cloud_lease = True
                        if not c.ui_is_live():
                            print(f"[INFO] {c_owner_name} has unsynced local state and is online. Pulling via direct handover...")
                        (ok_h, msg_h, new_own), _ = c.run_with_progress_box(
                            f"MC SERVER • HANDOVER ({c_owner_name} -> {cfg['node_name']})",
                            lambda cb: c.perform_handover_to_me(
                                cfg,
                                expected_owner_id=c_owner,
                                expected_cloud_epoch=c_epoch,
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
                        if new_own.get("epoch"):
                            c_epoch = int(new_own["epoch"])
                        skip_peer_poll = c_owner
                    else:
                        print(
                            f"[FAIL] Fail-closed: previous host '{c_owner_name}' stopped without finishing cloud upload (sync_state={c_sync_state}) and is offline.\n"
                            f"Ask {c_owner_name} to run 'mcserver sync-push' (or bring their PC online).",
                            file=sys.stderr,
                        )
                        return 1
                else:
                    handled_via_p2p = False
                    if not no_handover and c_owner in (cfg.get("peers") or {}):
                        ok_p, _, pdata = c.query_peer_status(cfg, c_owner, timeout=2.0)
                        if ok_p:
                            skip_peer_poll = c_owner
                            if (pdata.get("runtime") or {}).get("running") or pdata.get("local_offline_changes"):
                                c._set_local_operation(cfg, "handover", f"Live peer sync from {c_owner_name}")
                                set_local_op = True
                                ok_rsv, msg_rsv, _ = c.reserve_cloud_start(cfg, phase="handover", detail=f"Peer sync from {c_owner_name}")
                                if not ok_rsv:
                                    print(f"[FAIL] {msg_rsv}", file=sys.stderr)
                                    return 1
                                reserved_cloud_lease = True
                                if not c.ui_is_live():
                                    print(f"[INFO] {c_owner_name} is online with newer local changes. Syncing via direct handover...")
                                (ok_h, msg_h, new_own), _ = c.run_with_progress_box(
                                    f"MC SERVER • HANDOVER ({c_owner_name} -> {cfg['node_name']})",
                                    lambda cb: c.perform_handover_to_me(
                                        cfg,
                                        expected_owner_id=c_owner,
                                        expected_cloud_epoch=c_epoch,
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
                                if new_own.get("epoch"):
                                    c_epoch = int(new_own["epoch"])
                                handled_via_p2p = True
                                print(c.format_status_row("ok", "Live Peer Sync", msg_h, msg_width=0) if c.ui_is_live() else f"[ OK ] {msg_h}")

                    if not handled_via_p2p and (own.get("last_manifest_sha256") != c_manifest or not _primary_world_dir(cfg["server_dir"]).is_dir()):
                        c._set_local_operation(cfg, "pulling_cloud", f"Cloud Download ({c_owner_name})")
                        set_local_op = True
                        ok_rsv, msg_rsv, _ = c.reserve_cloud_start(cfg, phase="pulling_cloud", detail=f"Cloud Download ({c_owner_name})")
                        if not ok_rsv:
                            print(f"[FAIL] {msg_rsv}", file=sys.stderr)
                            return 1
                        reserved_cloud_lease = True
                        if not c.ui_is_live():
                            print(f"[INFO] Latest world is in cloud from {c_owner_name} (even if their PC is OFF). Syncing delta...")
                        (ok_pull, msg_pull), _ = c.run_with_progress_box(
                            f"MC SERVER • CLOUD PULL ({c_owner_name})",
                            lambda cb: c.pull_server_from_cloud(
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
                        print(c.format_status_row("ok", "Cloud Sync", msg_pull, msg_width=0) if c.ui_is_live() else f"[ OK ] {msg_pull}")
            elif c_epoch > 0 and c_owner == my_id and c_sync_state == "synced" and c_manifest:
                srv_p = Path(cfg["server_dir"]).expanduser()
                if not _primary_world_dir(srv_p).is_dir():
                    c._set_local_operation(cfg, "pulling_cloud", "Cloud Restore")
                    set_local_op = True
                    ok_rsv, msg_rsv, _ = c.reserve_cloud_start(cfg, phase="pulling_cloud", detail="Cloud Restore")
                    if not ok_rsv:
                        print(f"[FAIL] {msg_rsv}", file=sys.stderr)
                        return 1
                    reserved_cloud_lease = True
                    if not c.ui_is_live():
                        print("[INFO] Restoring world from cloud...")
                    (ok_pull, msg_pull), _ = c.run_with_progress_box(
                        "MC SERVER • CLOUD RESTORE",
                        lambda cb: c.pull_server_from_cloud(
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

            ok_run_peer, msg_run_peer = _check_any_peer_mc_running(cfg, skip_peer_poll=skip_peer_poll)
            if not ok_run_peer:
                print(f"[FAIL] {msg_run_peer}", file=sys.stderr)
                return 1

            ok_acq, msg_acq, new_cstate = c.acquire_cloud_lock(cfg, expected_epoch=c_epoch)
            if not ok_acq:
                print(f"[FAIL] Cloud lock rejected start: {msg_acq}", file=sys.stderr)
                return 1
            lock_acquired = True
            try:
                with c.cluster_mutex(timeout_seconds=10.0):
                    own = c.load_ownership(cfg)
                    own["epoch"] = int(new_cstate.get("epoch") or own.get("epoch") or 1)
                    own["owner_id"] = my_id
                    own["owner_name"] = cfg["node_name"]
                    own["mc_state"] = "running"
                    own["transfer_state"] = "idle"
                    if c_manifest:
                        own["last_manifest_sha256"] = c_manifest
                    c.save_ownership(own)
            except Exception as exc:
                from utils.cli_lifecycle import _rollback_failed_cloud_start
                _rollback_failed_cloud_start(cfg)
                print(f"[FAIL] Failed to persist local ownership after Cloud lock acquire: {exc}", file=sys.stderr)
                return 1
            return 0
        finally:
            if set_local_op:
                c._set_local_operation(cfg, "idle")
            if reserved_cloud_lease and not lock_acquired:
                c.release_cloud_reservation(cfg)

    safety = c.evaluate_local_start_safety(cfg, own, rt)
    if safety["can_start"]:
        if safety.get("unclean_previous_exit"):
            print(f"[WARN] {safety['reason']}")
            sess_lock = _primary_world_dir(cfg["server_dir"]) / "session.lock"
            if sess_lock.exists() and not rt["java_pids"] and not rt["tcp_port_open"]:
                sess_lock.unlink(missing_ok=True)
                print(f"[ OK ] Cleared stale {sess_lock.parent.name}/session.lock after confirming no Java process is running.")
        return 0

    if safety.get("needs_handover") and not no_handover:
        c._set_local_operation(cfg, "handover", "P2P Peer Handover")
        try:
            if not c.ui_is_live():
                print(f"[INFO] {safety['reason']}")
                print("[INFO] Initiating safe two-computer hosting handover...")

            (ok, msg, _), _ = c.run_with_progress_box(
                "MC SERVER • PEER HANDOVER",
                lambda cb: c.perform_handover_to_me(cfg, progress_cb=cb, backup_mode=("off" if skip_backup else None)),
                label="Peer Handover",
            )
            if not ok:
                print(f"[FAIL] {msg}", file=sys.stderr)
                return 1
            print(c.format_status_row("ok", "Handover", msg, msg_width=0) if c.ui_is_live() else f"[ OK ] {msg}")
            return 0
        finally:
            c._set_local_operation(cfg, "idle")

    print(f"[FAIL] {safety['reason']}", file=sys.stderr)
    return 1


def cmd_pre_resume(cfg: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Verify local/peer/Cloud ownership before resuming a paused Minecraft server."""
    from utils.sync_manifest import recover_incomplete_sync_rollbacks

    if cfg.get("server_dir"):
        ok_rec, msg_rec = recover_incomplete_sync_rollbacks(cfg["server_dir"])
        if not ok_rec:
            print(f"[FAIL] {msg_rec}", file=sys.stderr)
            return 1, {}
        if msg_rec:
            print(f"[WARN] {msg_rec}")
    if not cfg.get("enabled"):
        return 0, {"acquired_cloud": False}

    c = _cli()
    ok_busy, msg_busy = _check_peer_active_operations(cfg)
    if not ok_busy:
        print(f"[FAIL] {msg_busy}", file=sys.stderr)
        return 1, {}

    own = c.load_ownership(cfg)
    my_id = str(cfg["node_id"])
    rt = c.inspect_minecraft_runtime(
        cfg["server_dir"],
        server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
        tmux_session=cfg.get("tmux_session", "mc-cardboard"),
        mc_port=int(cfg.get("mc_port", 25565)),
    )

    acquired_cloud = False
    if c.cloud_configured(cfg):
        from utils.handover import finalize_pending_cloud_commit

        ok_pc, msg_pc, _ = finalize_pending_cloud_commit(cfg)
        if not ok_pc:
            print(f"[FAIL] Fail-closed: pending Cloud ownership update failed ({msg_pc})", file=sys.stderr)
            return 1, {}
        ok_cs, msg_cs, cstate = c.fetch_cloud_state(cfg)
        if not ok_cs:
            print(f"[FAIL] Fail-closed: cannot verify Cloudflare Durable Object lock ({msg_cs})", file=sys.stderr)
            return 1, {}
        c_epoch = int(cstate.get("epoch") or 0)
        c_owner = str(cstate.get("owner_id") or "")
        c_mc_state = str(cstate.get("mc_state") or "stopped")
        c_pending = cstate.get("pending_start")
        if isinstance(c_pending, dict) and c_pending.get("node_id") and c_pending.get("node_id") != my_id:
            p_who = str(c_pending.get("node_name") or c_pending.get("node_id"))
            p_what = str(c_pending.get("detail") or c_pending.get("phase") or "starting")
            print(f"[FAIL] Fail-closed: {p_who} is already syncing/starting in Cloud ({p_what}). Wait until they finish.", file=sys.stderr)
            return 1, {}
        if c_owner and c_owner != my_id:
            c_owner_name = str(cstate.get("owner_name") or c_owner)
            print(
                f"[FAIL] Cloud ownership moved to {c_owner_name} ({c_owner}) while paused. "
                "Run 'mcserver off' to clean up local providers and 'mcserver on' to sync.",
                file=sys.stderr,
            )
            return 1, {}
        ok_run_peer, msg_run_peer = _check_any_peer_mc_running(cfg)
        if not ok_run_peer:
            print(f"[FAIL] {msg_run_peer}", file=sys.stderr)
            return 1, {}
        if c_mc_state != "running" or c_owner != my_id:
            ok_acq, msg_acq, new_cstate = c.acquire_cloud_lock(cfg, expected_epoch=c_epoch)
            if not ok_acq:
                print(f"[FAIL] Cloud lock rejected resume: {msg_acq}", file=sys.stderr)
                return 1, {}
            acquired_cloud = True
            try:
                with c.cluster_mutex(timeout_seconds=10.0):
                    own2 = c.load_ownership(cfg)
                    own2["epoch"] = int(new_cstate.get("epoch") or own2.get("epoch") or 1)
                    own2["owner_id"] = my_id
                    own2["owner_name"] = cfg["node_name"]
                    c.save_ownership(own2)
            except Exception as exc:
                from utils.cli_lifecycle import _rollback_failed_cloud_start
                _rollback_failed_cloud_start(cfg, target_mc_state="paused")
                print(f"[FAIL] Failed to persist local ownership after Cloud resume acquire: {exc}", file=sys.stderr)
                return 1, {}
    else:
        safety = c.evaluate_local_start_safety(cfg, own, rt)
        if not safety["can_start"]:
            print(f"[FAIL] {safety['reason']}", file=sys.stderr)
            return 1, {}

    sess_lock = _primary_world_dir(cfg["server_dir"]) / "session.lock"
    if sess_lock.exists() and not rt["java_pids"] and not rt["tcp_port_open"]:
        sess_lock.unlink(missing_ok=True)
    return 0, {"acquired_cloud": acquired_cloud}


def cmd_post_start(cfg: dict[str, Any], providers_csv: str = "", addresses_json: str = "") -> int:
    if not cfg.get("enabled"):
        return 0
    c = _cli()
    with c.cluster_mutex(timeout_seconds=10.0):
        own = c.load_ownership(cfg)
        own["mc_state"] = "running"
        rt = c.inspect_minecraft_runtime(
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
        c.append_history(own, "server_started", f"providers={providers_csv or 'local'}")
        c.save_ownership(own)
    return 0


def cmd_post_stop(cfg: dict[str, Any]) -> int:
    if not cfg.get("enabled"):
        return 0
    c = _cli()
    try:
        with c.cluster_mutex(timeout_seconds=15.0):
            own = c.load_ownership(cfg)
            rt = c.inspect_minecraft_runtime(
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
            c.append_history(own, "server_stopped", "graceful")
            c.save_ownership(own)

        if c.cloud_configured(cfg):
            c._set_local_operation(cfg, "pushing_cloud", "Uploading updated server to Cloud")
            try:
                ok_ms, msg_ms, cs_stopped = c.mark_cloud_stopped(cfg)
                if not ok_ms:
                    with c.cluster_mutex(timeout_seconds=10.0):
                        own_ms = c.load_ownership(cfg)
                        if isinstance(cs_stopped, dict) and cs_stopped.get("owner_id"):
                            own_ms["owner_id"] = str(cs_stopped.get("owner_id") or "")
                            own_ms["owner_name"] = str(cs_stopped.get("owner_name") or own_ms["owner_id"])
                            if cs_stopped.get("epoch") is not None:
                                own_ms["epoch"] = int(cs_stopped["epoch"])
                        if not own_ms.get("owner_id") or own_ms.get("owner_id") == cfg["node_id"]:
                            own_ms["pending_cloud_sync"] = True
                            own_ms["last_cloud_sync_error"] = c.redact_cloud_secrets(f"mark-stopped failed: {msg_ms}")[:200]
                        c.save_ownership(own_ms)
                    print(f"[FAIL] Refusing Cloud push: could not mark host stopped in Cloud ({msg_ms}).", file=sys.stderr)
                    return 1
                exp_ep = (
                    int(cs_stopped["epoch"])
                    if (isinstance(cs_stopped, dict) and cs_stopped.get("epoch") is not None)
                    else None
                )
                if not c.ui_is_live():
                    print("[INFO] Syncing updated world files to Cloud so the other PC can host even when this PC is OFF...")
                push_kw: dict[str, Any] = {"backup_file": str(own.get("last_backup_file") or "")}
                if exp_ep is not None:
                    push_kw["expected_epoch"] = exp_ep
                (ok_push, msg_push, cstate), push_s = c.run_with_progress_box(
                    "MC SERVER • CLOUD SYNC",
                    lambda cb: c.push_server_to_cloud(cfg, progress_cb=cb, **push_kw),
                    label="Cloud Upload",
                )
                if not ok_push:
                    with c.cluster_mutex(timeout_seconds=10.0):
                        own_pf = c.load_ownership(cfg)
                        own_owner_pf = str(own_pf.get("owner_id") or "")
                        if not own_owner_pf or own_owner_pf == str(cfg.get("node_id") or ""):
                            own_pf["pending_cloud_sync"] = True
                            own_pf["last_cloud_sync_error"] = c.redact_cloud_secrets(msg_push or "Cloud push failed")[:200]
                            c.save_ownership(own_pf)
                    print(f"[WARN] Cloud sync upload incomplete: {msg_push}", file=sys.stderr)
                    print("[WARN] Re-run 'mcserver sync-push' before shutting down your PC.", file=sys.stderr)
                    return 1
                with c.cluster_mutex(timeout_seconds=10.0):
                    own2 = c.load_ownership(cfg)
                    own2["epoch"] = int(cstate.get("epoch") or own2.get("epoch") or 1)
                    own2["last_manifest_sha256"] = str(cstate.get("manifest_sha256") or "")
                    own2.pop("pending_cloud_sync", None)
                    own2.pop("last_cloud_sync_error", None)
                    own2.pop("last_cloud_sync_error_at", None)
                    c.save_ownership(own2)
                if c.ui_is_live():
                    print(c.format_status_row("ok", "Cloud Sync", msg_push, f"{push_s:.2f}s", msg_width=0))
                    print()
                else:
                    print(f"[ OK ] {msg_push}")
            finally:
                c._set_local_operation(cfg, "idle")
    except TimeoutError as e:
        print(f"[WARN] Local ownership state update deferred ({e}). Run 'mcserver sync-push' if Cloud is dirty.", file=sys.stderr)
        return 1
    return 0


def cmd_sync_push(cfg: dict[str, Any], rest: list[str]) -> int:
    """Push current local server state and verified manifest to Cloud storage."""
    c = _cli()
    rt = c.inspect_minecraft_runtime(
        cfg["server_dir"],
        server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
        tmux_session=cfg.get("tmux_session", "mc-cardboard"),
        mc_port=int(cfg.get("mc_port", 25565)),
    )
    if rt["running"]:
        print("[FAIL] Stop Minecraft first before pushing to Cloud.", file=sys.stderr)
        return 1
    if str(c.load_ownership(cfg).get("mc_state") or "") == "paused":
        print(
            "[FAIL] Server is currently paused with providers still active. Run 'mcserver off' first to stop providers and push to Cloud cleanly.",
            file=sys.stderr,
        )
        return 1
    if not c.cloud_configured(cfg):
        print("[FAIL] Cloud coordinator/storage is not configured.", file=sys.stderr)
        return 1
    ok_cs, msg_cs, cstate = c.fetch_cloud_state(cfg)
    if not ok_cs:
        print(f"[FAIL] Cloud coordinator unreachable: {msg_cs}", file=sys.stderr)
        return 1
    c_owner = str(cstate.get("owner_id") or "")
    c_sync = str(cstate.get("sync_state") or "")
    if c_owner and c_owner != cfg["node_id"] and cstate.get("mc_state") == "running":
        print(f"[FAIL] Refused: {c_owner} is currently running Minecraft.", file=sys.stderr)
        return 1
    if c_owner and c_owner != cfg["node_id"] and c_sync != "synced":
        print(
            f"[FAIL] Refused: '{c_owner}' holds unsynced state ({c_sync or 'dirty'}). "
            "Have them finish uploading or run 'mcserver recover --confirm-peer-offline' if confirmed offline.",
            file=sys.stderr,
        )
        return 1
    if c_owner and c_owner != cfg["node_id"] and c_sync == "synced" and "--force-seed" not in rest:
        print(f"[FAIL] Cloud already holds synced state from '{c_owner}'. Use 'mcserver on' to pull, or '--force-seed' if you are intentionally seeding.", file=sys.stderr)
        return 1
    c._set_local_operation(cfg, "pushing_cloud", "Pushing server state to Cloud")
    try:
        push_kw2: dict[str, Any] = {}
        if cstate.get("epoch") is not None:
            push_kw2["expected_epoch"] = int(cstate["epoch"])
        ok_p, msg_p, cstate2 = c.push_server_to_cloud(
            cfg,
            progress_cb=lambda pct, m: print(f"  [{pct:3d}%] {m}", flush=True),
            **push_kw2,
        )
    finally:
        c._set_local_operation(cfg, "idle")
    if not ok_p:
        print(f"[FAIL] {msg_p}", file=sys.stderr)
        return 1
    with c.cluster_mutex(timeout_seconds=10.0):
        own = c.load_ownership(cfg)
        own["epoch"] = int(cstate2.get("epoch") or own.get("epoch") or 1)
        own["owner_id"] = cfg["node_id"]
        own["owner_name"] = cfg["node_name"]
        own["mc_state"] = "stopped"
        own["last_manifest_sha256"] = str(cstate2.get("manifest_sha256") or "")
        own.pop("pending_cloud_sync", None)
        own.pop("last_cloud_sync_error", None)
        own.pop("last_cloud_sync_error_at", None)
        c.save_ownership(own)
    print(f"[ OK ] {msg_p}")
    return 0


def run_handover_and_sync_cloud(cfg: dict[str, Any], *, progress_cb=None) -> tuple[bool, str, dict[str, Any]]:
    """Run `perform_handover_to_me` and finalize Cloud DO to `stopped | synced` if left `running`."""
    c = _cli()
    c.ensure_local_agent(cfg)
    ok, msg, new_own = c.perform_handover_to_me(cfg, progress_cb=progress_cb)
    if ok and c.cloud_configured(cfg):
        rt_ho = c.inspect_minecraft_runtime(
            cfg["server_dir"],
            server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
            tmux_session=cfg.get("tmux_session", "mc-cardboard"),
            mc_port=int(cfg.get("mc_port", 25565)),
        )
        ho_sha = str((new_own or {}).get("last_manifest_sha256") or "").strip()
        if not rt_ho.get("running") and ho_sha:
            ok_cs, msg_cs, cs_ho = c.fetch_cloud_state(cfg)
            if not ok_cs:
                with c.cluster_mutex(timeout_seconds=10.0):
                    own_p = c.load_ownership(cfg)
                    own_p["pending_cloud_sync"] = True
                    c.save_ownership(own_p)
                return False, f"Handover applied locally, but Cloud state check failed ({msg_cs}); run 'mcserver sync-push' to finalize Cloud lock.", new_own
            if str(cs_ho.get("owner_id") or "") == cfg["node_id"] and str(cs_ho.get("mc_state") or "") == "running":
                ok_ms, msg_ms, cs_st = c.mark_cloud_stopped(cfg)
                if not ok_ms:
                    with c.cluster_mutex(timeout_seconds=10.0):
                        own_p = c.load_ownership(cfg)
                        own_p["pending_cloud_sync"] = True
                        c.save_ownership(own_p)
                    return False, f"Handover applied locally, but Cloud mark-stopped failed ({msg_ms}); run 'mcserver sync-push' to finalize Cloud lock.", new_own
                exp_ep = int(cs_st["epoch"]) if isinstance(cs_st, dict) and cs_st.get("epoch") is not None else None
                ok_sy, msg_sy, cs_sy = c.mark_cloud_synced(
                    cfg,
                    manifest_sha256=ho_sha,
                    backup_file=str((new_own or {}).get("last_backup_file") or ""),
                    expected_epoch=exp_ep,
                )
                if not ok_sy:
                    with c.cluster_mutex(timeout_seconds=10.0):
                        own_p = c.load_ownership(cfg)
                        own_p["pending_cloud_sync"] = True
                        c.save_ownership(own_p)
                    return False, f"Handover applied locally, but Cloud mark-synced failed ({msg_sy}); run 'mcserver sync-push' to finalize Cloud lock.", new_own
                if isinstance(cs_sy, dict):
                    with c.cluster_mutex(timeout_seconds=10.0):
                        own_sy = c.load_ownership(cfg)
                        if cs_sy.get("epoch") is not None:
                            own_sy["epoch"] = int(cs_sy["epoch"])
                        own_sy["mc_state"] = "stopped"
                        own_sy.pop("pending_cloud_sync", None)
                        c.save_ownership(own_sy)
                        new_own = own_sy
    return ok, msg, new_own
