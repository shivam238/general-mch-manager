from __future__ import annotations

import concurrent.futures
import hashlib
import hmac
import json
import os
import platform
import secrets
import shutil
import subprocess
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

try:
    import requests
except ImportError:
    requests = None

from utils import backup_manager
from utils.cluster_state import (
    LOCAL_TOKEN_HEADER,
    append_history,
    cas_update_coordinator_state,
    cluster_mutex,
    evaluate_local_start_safety,
    fetch_coordinator_state,
    get_or_create_local_token,
    is_cluster_admin,
    load_cluster_config,
    load_ownership,
    merge_remote_peers,
    peer_endpoints,
    query_peer_status,
    query_peers_parallel,
    save_ownership,
    sign_cluster_headers,
    utc_now_iso,
)
from utils.process_guard import inspect_minecraft_runtime, wait_for_minecraft_stopped
from utils.sync_manifest import (
    apply_staged_sync,
    build_manifest,
    compute_sync_plan,
    load_manifest_cache,
    manifest_stat_cache_path,
    record_applied_manifest_cache,
    recover_incomplete_sync_rollbacks,
    save_manifest_cache,
    stage_has_verified_file,
    staging_dir_for,
    verify_manifest_digest,
    write_staged_file_from_stream,
)


def _fedora_mcserver_bin() -> str | None:
    cand = Path.home() / ".local" / "bin" / "mcserver"
    if cand.is_file():
        return str(cand)
    return shutil.which("mcserver")


def sign_handover_manifest_response(
    cluster_secret: str,
    nonce: str,
    transfer_id: str,
    epoch: int,
    manifest_sha256: str,
) -> str:
    """Compute HMAC-SHA256 binding a handover manifest response to the requester's nonce."""
    msg = f"HANDOVER-PREPARE-RESP\n{nonce}\n{transfer_id}\n{int(epoch)}\n{manifest_sha256}".encode("utf-8")
    return hmac.new(str(cluster_secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _atomic_write_text(path: Path, text: str) -> None:
    """Atomically write text to a file via a sibling temp file + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except Exception:
            pass
        raise


def _stop_local_minecraft_for_handover(
    cfg: dict[str, Any],
    *,
    mc_controller=None,
    log_cb: Callable[[str], None] | None = None,
) -> tuple[bool, str]:
    """Gracefully stop local Minecraft and providers, then verify Java exit."""
    def log(m: str) -> None:
        if log_cb:
            log_cb(m)

    server_dir = Path(cfg["server_dir"]).expanduser()
    server_jar = cfg.get("server_jar", "fabric-server-launch.jar")
    tmux_session = cfg.get("tmux_session", "mc-cardboard")
    mc_port = int(cfg.get("mc_port", 25565))

    rt = inspect_minecraft_runtime(
        server_dir,
        server_jar=server_jar,
        tmux_session=tmux_session,
        mc_port=mc_port,
    )

    if rt["running"]:
        if mc_controller is not None and mc_controller.is_running():
            log("Sending save-all + stop to managed Minecraft process...")
            if not mc_controller.stop(timeout_seconds=180.0, force_kill_on_timeout=False):
                return False, "Minecraft process did not exit within timeout."
        elif platform.system() != "Windows" and rt.get("tmux_session"):
            mc_bin = _fedora_mcserver_bin()
            is_legacy_bash = False
            if mc_bin:
                try:
                    is_legacy_bash = b"mc_cli.py" not in Path(mc_bin).read_bytes()
                except OSError:
                    is_legacy_bash = False
            if is_legacy_bash and mc_bin:
                log("Stopping legacy Fedora server via mcserver off (non-interactive handover)...")
                env = os.environ.copy()
                env["MCSERVER_HANDOVER_STOP"] = "1"
                env["MCSERVER_SKIP_BACKUP_PROMPT"] = "1"
                env["MCSERVER_PLAIN_UI"] = "1"
                env["MCSERVER_NO_CLUSTER_HOOK"] = "1"
                try:
                    r = subprocess.run(
                        [mc_bin, "off"],
                        env=env,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=240,
                        check=False,
                    )
                except (subprocess.TimeoutExpired, OSError) as exc:
                    return False, f"Fedora mcserver off failed: {exc}"
                if r.returncode != 0:
                    return False, f"Fedora mcserver off failed (rc={r.returncode}): {r.stdout}\n{r.stderr}".strip()
            else:
                subprocess.run(["tmux", "send-keys", "-t", tmux_session, "Enter", "save-all", "Enter"], check=False)
                time.sleep(2)
                subprocess.run(["tmux", "send-keys", "-t", tmux_session, "Enter", "stop", "Enter"], check=False)
        elif mc_controller is None:
            # Fallback only when not running inside the active agent's ServerController
            agent_port = int(cfg.get("agent_port") or 7842)
            if requests is not None:
                try:
                    requests.post(
                        f"http://127.0.0.1:{agent_port}/v1/local/stop",
                        json={"skip_backup": True},
                        headers={LOCAL_TOKEN_HEADER: get_or_create_local_token()},
                        timeout=190,
                    )
                except Exception:
                    pass

    log("Waiting for confirmed Java process exit and port release...")
    stopped_ok, final_rt = wait_for_minecraft_stopped(
        server_dir,
        server_jar=server_jar,
        tmux_session=tmux_session,
        mc_port=mc_port,
        timeout_seconds=180.0,
    )
    if not stopped_ok:
        return False, f"Minecraft Java/port did not stop cleanly: {final_rt}"

    # Remove stale session.lock only if Java is confirmed dead
    wdirs = backup_manager.get_world_dirs(server_dir)
    for wd in (wdirs or ["world"]):
        sess_lock = server_dir / wd / "session.lock"
        if sess_lock.exists() and not final_rt["java_pids"] and not final_rt["tcp_port_open"]:
            try:
                sess_lock.unlink(missing_ok=True)
            except OSError:
                pass

    return True, "Minecraft stopped and Java exit confirmed."


def handle_handover_prepare(
    cfg: dict[str, Any],
    req_body: dict[str, Any],
    *,
    mc_controller=None,
) -> tuple[int, dict[str, Any]]:
    """Server-side handler on CURRENT OWNER: stop MC, create verified backup, build manifest."""
    requester_id = str(req_body.get("requester_id") or "").strip()
    requester_name = str(req_body.get("requester_name") or requester_id).strip()
    expected_epoch_raw = req_body.get("expected_epoch")
    expected_epoch: int | None = None
    if expected_epoch_raw is not None:
        try:
            expected_epoch = int(expected_epoch_raw)
        except (TypeError, ValueError):
            return 400, {"ok": False, "msg": "Invalid expected_epoch"}
    requested_tid = str(req_body.get("transfer_id") or "").strip()

    if not requester_id or requester_id == cfg["node_id"]:
        return 400, {"ok": False, "msg": "Invalid requester_id"}

    requester_eps = req_body.get("requester_endpoints")
    requester_port = req_body.get("requester_port")

    with cluster_mutex(timeout_seconds=15.0):
        own = load_ownership(cfg)
        my_id = cfg["node_id"]
        cur_epoch = int(own.get("epoch") or 1)

        if isinstance(requester_eps, list):
            clean_req_eps = [str(x).strip() for x in requester_eps if str(x).strip()]
            if clean_req_eps:
                try:
                    cur_cfg = load_cluster_config()
                    revoked = {str(x).strip() for x in (cur_cfg.get("revoked_peers") or []) if str(x).strip()}
                    if requester_id not in revoked:
                        req_port_int = int(requester_port or (cur_cfg.get("peers") or {}).get(requester_id, {}).get("port") or 7842)
                        merge_remote_peers(
                            cur_cfg,
                            {requester_id: {"name": requester_name, "endpoints": clean_req_eps, "port": req_port_int}},
                            persist=True,
                            _locked=True,
                        )
                except Exception:
                    pass

        if own.get("owner_id") != my_id:
            return 409, {
                "ok": False,
                "msg": f"This host ({my_id}) is NOT the current owner (owner={own.get('owner_id')}, epoch={cur_epoch}).",
                "ownership": own,
            }

        if expected_epoch is not None and expected_epoch != cur_epoch:
            return 409, {
                "ok": False,
                "msg": f"Epoch mismatch (expected {expected_epoch}, actual {cur_epoch}).",
                "ownership": own,
            }

        # Resume/retry for same transfer_id: refresh live manifest from disk so deleted/fixed files never loop on 404
        if (
            own.get("transfer_state") == "transferring"
            and own.get("pending_new_owner") == requester_id
            and requested_tid
            and own.get("transfer_id") == requested_tid
        ):
            rt_retry = inspect_minecraft_runtime(
                cfg["server_dir"],
                server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
                tmux_session=cfg.get("tmux_session", "mc-cardboard"),
                mc_port=int(cfg.get("mc_port", 25565)),
            )
            if not rt_retry["running"]:
                try:
                    cache_path = manifest_stat_cache_path(cfg)
                    manifest = build_manifest(cfg["server_dir"], cached_manifest=load_manifest_cache(cache_path))
                    save_manifest_cache(cache_path, manifest)
                    manifest_path = Path(cfg["backups_dir"]).parent / ".mc-last-manifest.json"
                    _atomic_write_text(manifest_path, json.dumps(manifest, separators=(",", ":")))
                    own["last_manifest_sha256"] = manifest["manifest_sha256"]
                    save_ownership(own)
                    req_nonce = str(req_body.get("nonce") or "").strip()
                    resp_hmac = sign_handover_manifest_response(
                        str(cfg.get("cluster_secret") or ""),
                        req_nonce,
                        requested_tid,
                        cur_epoch,
                        str(manifest.get("manifest_sha256") or ""),
                    )
                    return 200, {
                        "ok": True,
                        "transfer_id": requested_tid,
                        "epoch": cur_epoch,
                        "backup_file": own.get("last_backup_file", ""),
                        "manifest": manifest,
                        "manifest_hmac": resp_hmac,
                        "idempotent": True,
                    }
                except Exception:
                    pass

        cur_tstate = str(own.get("transfer_state") or "idle")
        cur_pending = str(own.get("pending_new_owner") or "").strip()
        if cur_tstate != "idle" and cur_pending != requester_id:
            stale_prep = False
            if cur_tstate == "preparing":
                try:
                    started_iso = str(own.get("transfer_started_at") or own.get("updated_at_utc") or "")
                    if started_iso:
                        from datetime import datetime, timezone
                        dt = datetime.fromisoformat(started_iso.replace("Z", "+00:00"))
                        if dt.tzinfo is None:
                            dt = dt.replace(tzinfo=timezone.utc)
                        stale_prep = (datetime.now(timezone.utc) - dt).total_seconds() > 300.0
                except Exception:
                    stale_prep = False
            if not stale_prep:
                return 409, {
                    "ok": False,
                    "msg": (
                        f"Handover already in progress ({cur_tstate} for '{cur_pending or '?'}'). "
                        f"Have '{cur_pending or '?'}' re-run 'mcserver on' to resume, "
                        f"or on '{my_id}' run 'mcserver handover-abort' (or 'mcserver recover') if it was cancelled."
                    ),
                    "ownership": own,
                }

        transfer_id = requested_tid or f"xfer-{int(time.time())}-{uuid.uuid4().hex[:8]}"
        own["transfer_state"] = "preparing"
        own["transfer_id"] = transfer_id
        own["pending_new_owner"] = requester_id
        own["transfer_started_at"] = utc_now_iso()
        append_history(own, "handover_prepare_start", f"to={requester_id} tid={transfer_id}")
        save_ownership(own)

        ok_stop, stop_msg = _stop_local_minecraft_for_handover(cfg, mc_controller=mc_controller)
        if not ok_stop:
            own["transfer_state"] = "idle"
            own["pending_new_owner"] = ""
            own["transfer_id"] = ""
            append_history(own, "handover_prepare_failed_stop", stop_msg)
            save_ownership(own)
            return 500, {"ok": False, "msg": stop_msg}

        own["mc_state"] = "stopped"
        own["mc_pid"] = None
        own["active_providers"] = []
        own["joining_addresses"] = {}
        own.pop("paused_providers", None)
        own.pop("paused_mode", None)
        own.pop("requested_providers", None)
        own.pop("paused_force", None)
        own.pop("paused_until_epoch", None)
        own.pop("paused_at_utc", None)
        own.pop("last_pause_expired_at", None)
        save_ownership(own)

        # In Cloud mode, clear mc_state="running" on the DO before transferring ownership
        # (commit-transfer rejects with HTTP 409 while Cloud reports MC running on the old owner).
        from utils.cloud_sync import cloud_configured as _cloud_cfg, fetch_cloud_state as _fetch_cs, mark_cloud_stopped as _mark_stopped
        if cfg.get("enabled") and _cloud_cfg(cfg):
            ok_cs_p, _, cs_p = _fetch_cs(cfg)
            if ok_cs_p and str(cs_p.get("owner_id") or "") == my_id and str(cs_p.get("mc_state") or "") == "running":
                ok_ms_p, msg_ms_p, _ = _mark_stopped(cfg)
                if not ok_ms_p:
                    own["transfer_state"] = "idle"
                    own["pending_new_owner"] = ""
                    own["transfer_id"] = ""
                    append_history(own, "handover_prepare_failed_cloud_stop", str(msg_ms_p))
                    save_ownership(own)
                    return 503, {"ok": False, "msg": f"Failed to mark host stopped in Cloud before handover: {msg_ms_p}"}

        # Create fast incremental/differential safety backup before transferring hosting
        try:
            bkp_res = backup_manager.create_handover_safety_backup(
                cfg["server_dir"],
                cfg["backups_dir"],
                keep=int(cfg.get("backup_retention", 10)),
                cluster_id=str(cfg.get("cluster_id") or ""),
            )
        except Exception as e:
            own["transfer_state"] = "idle"
            own["pending_new_owner"] = ""
            own["transfer_id"] = ""
            append_history(own, "handover_prepare_failed_backup", str(e))
            save_ownership(own)
            return 500, {"ok": False, "msg": f"Verified backup creation failed: {e}"}

        # Build deterministic SHA-256 sync manifest (using stat cache for unchanged files)
        try:
            cache_path = manifest_stat_cache_path(cfg)
            manifest = build_manifest(cfg["server_dir"], cached_manifest=load_manifest_cache(cache_path))
            save_manifest_cache(cache_path, manifest)
        except Exception as e:
            own["transfer_state"] = "idle"
            own["pending_new_owner"] = ""
            own["transfer_id"] = ""
            append_history(own, "handover_prepare_failed_manifest", str(e))
            save_ownership(own)
            return 500, {"ok": False, "msg": f"Manifest build failed: {e}"}

        manifest_cache = Path(cfg["backups_dir"]).parent / ".mc-last-manifest.json"
        _atomic_write_text(manifest_cache, json.dumps(manifest, separators=(",", ":")))

        backup_archive = bkp_res.get("archive")
        backup_name = (
            backup_archive.name
            if backup_archive is not None
            else str(bkp_res.get("base_archive") or own.get("last_backup_file") or "")
        )
        own["transfer_state"] = "transferring"
        if backup_name:
            own["last_backup_file"] = backup_name
        own["last_manifest_sha256"] = manifest["manifest_sha256"]
        append_history(own, "handover_prepared", f"to={requester_id} backup={backup_name or 'unchanged'}")
        save_ownership(own)

        req_nonce = str(req_body.get("nonce") or "").strip()
        resp_hmac = sign_handover_manifest_response(
            str(cfg.get("cluster_secret") or ""),
            req_nonce,
            transfer_id,
            cur_epoch,
            str(manifest.get("manifest_sha256") or ""),
        )
        return 200, {
            "ok": True,
            "transfer_id": transfer_id,
            "epoch": cur_epoch,
            "owner_id": my_id,
            "owner_name": cfg["node_name"],
            "backup_file": backup_name,
            "manifest": manifest,
            "manifest_hmac": resp_hmac,
        }


def handle_handover_commit(cfg: dict[str, Any], req_body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Server-side handler on PREVIOUS OWNER: atomically commit ownership transfer E -> E + 1."""
    new_owner_id = str(req_body.get("new_owner_id") or "").strip()
    new_owner_name = str(req_body.get("new_owner_name") or new_owner_id).strip()
    transfer_id = str(req_body.get("transfer_id") or "").strip()
    if not new_owner_id or not transfer_id:
        return 400, {"ok": False, "msg": "Missing new_owner_id or transfer_id"}
    try:
        expected_epoch = int(req_body.get("expected_epoch") or 0)
    except (TypeError, ValueError):
        return 400, {"ok": False, "msg": "Invalid expected_epoch"}
    manifest_sha = str(req_body.get("manifest_sha256") or "").strip().lower()

    with cluster_mutex(timeout_seconds=15.0):
        own = load_ownership(cfg)
        cur_epoch = int(own.get("epoch") or 1)

        # Idempotent commit replay check
        if (
            own.get("owner_id") == new_owner_id
            and cur_epoch == expected_epoch + 1
            and own.get("transfer_id") == transfer_id
            and own.get("transfer_state") == "idle"
        ):
            resp_idem: dict[str, Any] = {"ok": True, "ownership": own, "idempotent": True}
            if isinstance(own.get("last_transfer_grant"), dict):
                resp_idem["transfer_grant"] = own["last_transfer_grant"]
            return 200, resp_idem

        if own.get("owner_id") != cfg["node_id"]:
            return 409, {"ok": False, "msg": "Host is no longer owner", "ownership": own}
        if cur_epoch != expected_epoch:
            return 409, {"ok": False, "msg": f"Epoch conflict ({cur_epoch} != {expected_epoch})", "ownership": own}
        if own.get("transfer_id") != transfer_id or own.get("pending_new_owner") != new_owner_id:
            return 409, {"ok": False, "msg": "Transfer ID or pending owner mismatch", "ownership": own}
        if manifest_sha and own.get("last_manifest_sha256") != manifest_sha:
            return 409, {"ok": False, "msg": "Manifest SHA-256 mismatch", "ownership": own}

        # Double-check Java is still completely stopped before releasing ownership
        rt = inspect_minecraft_runtime(
            cfg["server_dir"],
            server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
            tmux_session=cfg.get("tmux_session", "mc-cardboard"),
            mc_port=int(cfg.get("mc_port", 25565)),
        )
        if rt["running"]:
            return 409, {"ok": False, "msg": "Local Minecraft unexpectedly running; refusing commit!"}

        # Ensure Cloud DO is not still marked mc_state="running" on this host before releasing ownership
        from utils.cloud_sync import cloud_configured as _cloud_cfg_c, fetch_cloud_state as _fetch_cs_c, mark_cloud_stopped as _mark_stopped_c
        if cfg.get("enabled") and _cloud_cfg_c(cfg):
            ok_cs_c, msg_cs_c, cs_c = _fetch_cs_c(cfg)
            if not ok_cs_c:
                return 503, {"ok": False, "msg": f"Cannot verify Cloud lock state before commit: {msg_cs_c}"}
            if str(cs_c.get("owner_id") or "") == str(cfg["node_id"]) and str(cs_c.get("mc_state") or "") == "running":
                ok_ms_c, msg_ms_c, _ = _mark_stopped_c(cfg)
                if not ok_ms_c:
                    return 503, {"ok": False, "msg": f"Failed to mark host stopped in Cloud before commit: {msg_ms_c}"}

        # Optional external coordinator CAS update
        coord_ok, coord_msg, _, etag = fetch_coordinator_state(cfg)
        if not coord_ok:
            return 503, {"ok": False, "msg": coord_msg}
        new_epoch = cur_epoch + 1
        next_own = dict(own)
        next_own["epoch"] = new_epoch
        next_own["owner_id"] = new_owner_id
        next_own["owner_name"] = new_owner_name
        next_own["mc_state"] = "stopped"
        next_own["mc_pid"] = None
        next_own["transfer_state"] = "idle"
        next_own["pending_new_owner"] = ""
        next_own["active_providers"] = []
        next_own["joining_addresses"] = {}
        for _stale_k in (
            "pending_cloud_sync",
            "last_cloud_sync_error",
            "last_cloud_sync_error_at",
            "pending_cloud_recover",
            "pending_cloud_commit",
            "pending_handover_commit",
            "paused_providers",
            "paused_mode",
            "requested_providers",
            "paused_force",
            "paused_until_epoch",
            "paused_at_utc",
            "last_pause_expired_at",
        ):
            next_own.pop(_stale_k, None)
        append_history(next_own, "handover_committed", f"new_owner={new_owner_id} epoch={new_epoch} tid={transfer_id}")

        if cfg.get("coordinator_url"):
            cas_ok, cas_msg = cas_update_coordinator_state(
                cfg,
                {
                    "cluster_id": cfg["cluster_id"],
                    "epoch": new_epoch,
                    "owner_id": new_owner_id,
                    "owner_name": new_owner_name,
                    "manifest_sha256": manifest_sha,
                    "updated_at_utc": utc_now_iso(),
                },
                etag,
            )
            if not cas_ok:
                return 409, {"ok": False, "msg": cas_msg}

        transfer_grant = None
        try:
            from utils import ed25519
            from utils.cluster_state import ensure_node_keypair
            my_seed, _, _ = ensure_node_keypair()
            transfer_grant = ed25519.sign_transfer_grant(
                my_seed,
                cluster_id=str(cfg.get("cluster_id") or ""),
                from_owner_id=str(cfg["node_id"]),
                to_owner_id=new_owner_id,
                manifest_sha256=manifest_sha or str(own.get("last_manifest_sha256") or "").strip().lower(),
                transfer_id=transfer_id,
            )
            next_own["last_transfer_grant"] = transfer_grant
        except Exception as exc:
            return 500, {"ok": False, "msg": f"Failed to sign transfer_grant: {exc}"}
        saved = save_ownership(next_own)
        resp_ok: dict[str, Any] = {"ok": True, "ownership": saved}
        if transfer_grant is not None:
            resp_ok["transfer_grant"] = transfer_grant
        return 200, resp_ok


def handle_handover_transfer_grant(cfg: dict[str, Any], req_body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Server-side handler on PREVIOUS OWNER: re-sign a fresh transfer_grant for the already-committed new owner."""
    req_id = str(req_body.get("requester_id") or "").strip()
    manifest_sha = str(req_body.get("manifest_sha256") or "").strip().lower().lower()
    if not req_id:
        return 400, {"ok": False, "msg": "Missing requester_id"}
    my_id = str(cfg.get("node_id") or "").strip()
    with cluster_mutex(timeout_seconds=10.0):
        own = load_ownership(cfg)
        if str(own.get("owner_id") or "") != req_id or str(own.get("transfer_state") or "idle") != "idle":
            return 409, {"ok": False, "msg": "No completed handover committed to this requester"}
        prev_grant = own.get("last_transfer_grant")
        if not isinstance(prev_grant, dict):
            return 404, {"ok": False, "msg": "No stored transfer grant available"}
        if str(prev_grant.get("from_owner_id") or "") != my_id or str(prev_grant.get("to_owner_id") or "") != req_id:
            return 403, {"ok": False, "msg": "Stored transfer grant does not match requester"}
        prev_man = str(prev_grant.get("manifest_sha256") or "").strip().lower()
        if manifest_sha and prev_man and manifest_sha != prev_man:
            return 409, {"ok": False, "msg": "Manifest SHA-256 does not match committed handover"}
        base_tid = str(own.get("transfer_id") or prev_grant.get("transfer_id") or "").strip()
        if not base_tid:
            return 409, {"ok": False, "msg": "Missing transfer_id for committed handover"}
        fresh_tid = f"{base_tid}-r{secrets.token_hex(4)}"[:128]
        from utils import ed25519
        from utils.cluster_state import ensure_node_keypair
        my_seed, _, _ = ensure_node_keypair()
        fresh_grant = ed25519.sign_transfer_grant(
            my_seed,
            cluster_id=str(cfg.get("cluster_id") or ""),
            from_owner_id=my_id,
            to_owner_id=req_id,
            manifest_sha256=(prev_man or manifest_sha),
            transfer_id=fresh_tid,
        )
        own["last_transfer_grant"] = fresh_grant
        save_ownership(own)
        return 200, {"ok": True, "transfer_grant": fresh_grant}


def _refresh_transfer_grant_from_peer(cfg: dict[str, Any], from_owner_id: str, manifest_sha256: str) -> dict[str, Any] | None:
    """Ask the previous owner to re-sign a fresh transfer_grant after expiry/loss."""
    pid = str(from_owner_id or "").strip()
    if not pid or pid == str(cfg.get("node_id") or ""):
        return None
    for ep in peer_endpoints(cfg, pid):
        try:
            code, resp = _signed_post(
                cfg,
                ep,
                "/v1/cluster/handover/transfer-grant",
                {
                    "requester_id": str(cfg["node_id"]),
                    "manifest_sha256": str(manifest_sha256 or "").strip().lower(),
                },
                timeout=8.0,
            )
            if code == 200 and isinstance(resp, dict) and isinstance(resp.get("transfer_grant"), dict):
                return dict(resp["transfer_grant"])
        except Exception:
            continue
    return None


def handle_handover_abort(cfg: dict[str, Any], req_body: dict[str, Any], *, sender_id: str = "") -> tuple[int, dict[str, Any]]:
    transfer_id = str(req_body.get("transfer_id") or "").strip()
    sender = str(sender_id or "").strip()
    with cluster_mutex(timeout_seconds=10.0):
        own = load_ownership(cfg)
        pending_new = str(own.get("pending_new_owner") or "").strip()
        if sender and pending_new and sender != pending_new and sender != str(cfg.get("node_id") or "").strip():
            cur_cfg = load_cluster_config()
            if not is_cluster_admin(cur_cfg, sender):
                return 403, {"ok": False, "msg": f"Only '{pending_new}' or a cluster admin can abort this handover"}
        if own.get("owner_id") == cfg["node_id"] and (not transfer_id or own.get("transfer_id") == transfer_id):
            own["transfer_state"] = "idle"
            own["pending_new_owner"] = ""
            own["transfer_id"] = ""
            append_history(own, "handover_aborted", f"tid={transfer_id}")
            save_ownership(own)
        return 200, {"ok": True, "ownership": own}


def _signed_post(
    cfg: dict[str, Any],
    endpoint: str,
    path: str,
    payload: dict[str, Any],
    timeout: float = 30.0,
) -> tuple[int, dict[str, Any]]:
    if requests is None:
        raise RuntimeError("Python 'requests' package is required")
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    headers = sign_cluster_headers(cfg["cluster_secret"], "POST", path, body, sender_id=cfg["node_id"])
    headers["Content-Type"] = "application/json"
    r = requests.post(f"http://{endpoint}{path}", data=body, headers=headers, timeout=timeout)
    try:
        data = r.json()
    except Exception:
        data = {"ok": False, "msg": r.text[:300]}
    if not isinstance(data, dict):
        data = {"ok": False, "msg": "Malformed non-object JSON response"}
    return r.status_code, data


def _abort_peer_handover(cfg: dict[str, Any], endpoint: str, transfer_id: str) -> None:
    """Best-effort reset of peer transferring state when handover aborts before commit."""
    if not endpoint or not transfer_id:
        return
    try:
        _signed_post(
            cfg,
            endpoint,
            "/v1/cluster/handover/abort",
            {"transfer_id": transfer_id},
            timeout=5.0,
        )
    except Exception:
        pass


def _finalize_pending_handover_to_me_unlocked(
    cfg: dict[str, Any],
    own: dict[str, Any],
    from_owner_id: str,
    peer_own: dict[str, Any],
    *,
    cloud_epoch_at_start: int | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    """Reconcile local ownership and Cloud lock after peer already committed handover to this node."""
    from utils.cloud_sync import cloud_configured

    my_id = str(cfg["node_id"])
    pending_ho = own.get("pending_handover_commit")
    if not isinstance(pending_ho, dict):
        pending_ho = {}

    manifest_sha = str(
        pending_ho.get("manifest_sha256")
        or peer_own.get("last_manifest_sha256")
        or own.get("last_manifest_sha256")
        or ""
    ).strip()

    new_own = dict(own)
    try:
        p_epoch = int(peer_own.get("epoch") or own.get("epoch") or 1)
    except (TypeError, ValueError):
        p_epoch = int(own.get("epoch") or 1)
    new_own["epoch"] = max(int(own.get("epoch") or 1), p_epoch)
    new_own["owner_id"] = my_id
    new_own["owner_name"] = str(peer_own.get("owner_name") or cfg["node_name"])
    new_own["mc_state"] = "stopped"
    new_own["mc_pid"] = None
    new_own["transfer_state"] = "idle"
    new_own["pending_new_owner"] = ""
    new_own["transfer_id"] = ""
    if manifest_sha:
        new_own["last_manifest_sha256"] = manifest_sha
    new_own.pop("pending_handover_commit", None)

    if cloud_configured(cfg):
        exp_cloud_ep = pending_ho.get("expected_cloud_epoch")
        if exp_cloud_ep is None:
            exp_cloud_ep = cloud_epoch_at_start
        pending_info: dict[str, Any] = {
            "from_owner_id": str(pending_ho.get("from_owner_id") or from_owner_id or my_id),
            "manifest_sha256": manifest_sha,
        }
        if exp_cloud_ep is not None:
            pending_info["expected_cloud_epoch"] = int(exp_cloud_ep)
        peer_grant = peer_own.get("last_transfer_grant")
        if (
            isinstance(peer_grant, dict)
            and str(peer_grant.get("to_owner_id") or "") == my_id
            and str(peer_grant.get("from_owner_id") or "") == pending_info["from_owner_id"]
        ):
            pending_info["transfer_grant"] = dict(peer_grant)
        new_own["pending_cloud_commit"] = pending_info
    save_ownership(new_own)

    if cloud_configured(cfg):
        ok_c, msg_c, new_own = _finalize_pending_cloud_commit_unlocked(cfg)
        if not ok_c:
            return False, f"Local handover succeeded, but Cloud update failed: {msg_c}. Run 'mcserver on' to retry.", new_own
    return True, "Recovered completed handover commit and synchronized ownership.", new_own


_dl_thread_local = threading.local()


def _get_download_client():
    sess = getattr(_dl_thread_local, "session", None)
    if sess is None and requests is not None and hasattr(requests, "Session"):
        sess = requests.Session()
        _dl_thread_local.session = sess
    return sess if sess is not None else requests


def _download_file_verified(
    cfg: dict[str, Any],
    endpoint: str,
    stage_root: Path,
    rel_posix: str,
    expected_size: int,
    expected_sha: str,
    timeout: float = 300.0,
) -> None:
    if requests is None:
        raise RuntimeError("Python 'requests' package is required")
    if stage_has_verified_file(stage_root, rel_posix, expected_size, expected_sha):
        return
    path = "/v1/cluster/sync/file"
    body = json.dumps({"path": rel_posix}, separators=(",", ":")).encode("utf-8")
    client = _get_download_client()
    for attempt in range(3):
        headers = sign_cluster_headers(cfg["cluster_secret"], "POST", path, body, sender_id=cfg["node_id"])
        headers["Content-Type"] = "application/json"
        try:
            with client.post(f"http://{endpoint}{path}", data=body, headers=headers, stream=True, timeout=timeout) as r:
                if r.status_code != 200:
                    if r.status_code not in (408, 429, 500, 502, 503, 504) or attempt == 2:
                        raise RuntimeError(f"Failed downloading {rel_posix} (HTTP {r.status_code}): {r.text[:200]}")
                else:
                    write_staged_file_from_stream(
                        stage_root,
                        rel_posix,
                        expected_size,
                        expected_sha,
                        r.iter_content(chunk_size=1024 * 256),
                    )
                    return
        except Exception as exc:
            if isinstance(exc, RuntimeError) and f"Failed downloading {rel_posix}" in str(exc):
                raise
            if attempt == 2:
                raise
        time.sleep(0.4 * (attempt + 1))


def _finalize_pending_cloud_commit_unlocked(cfg: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
    """Internal helper assuming caller already holds cluster_mutex."""
    from utils.cloud_sync import commit_cloud_p2p_transfer, fetch_cloud_state

    own = load_ownership(cfg)
    pending = own.get("pending_cloud_commit")
    if not pending:
        return True, "OK", own
    my_id = cfg["node_id"]
    if own.get("owner_id") != my_id:
        own.pop("pending_cloud_commit", None)
        return True, "OK", save_ownership(own)

    ok, msg, cstate = fetch_cloud_state(cfg)
    if not ok:
        return False, msg, own
    c_owner = str(cstate.get("owner_id") or "")
    c_epoch = int(cstate.get("epoch") or 0)
    if c_owner != my_id:
        if c_owner not in ("", pending["from_owner_id"]):
            return False, f"Cloud owner changed to '{c_owner}'; refusing to overwrite it.", own
        expected_cloud_ep = pending.get("expected_cloud_epoch")
        if expected_cloud_ep is None and str(cstate.get("mc_state") or "stopped") == "running":
            return False, f"Cloud shows '{c_owner}' is actively running Minecraft; refusing to overwrite it.", own
        if expected_cloud_ep is not None and c_epoch > int(expected_cloud_ep):
            return (
                False,
                f"Cloud epoch advanced ({expected_cloud_ep} -> {c_epoch}) after handover; refusing stale overwrite.",
                own,
            )
        cur_grant = pending.get("transfer_grant") if isinstance(pending.get("transfer_grant"), dict) else None
        if str(cstate.get("sync_state") or "") != "synced":
            now_ts = int(time.time())
            try:
                g_exp = int(cur_grant.get("exp") or 0) if cur_grant else 0
            except (TypeError, ValueError):
                g_exp = 0
            if cur_grant is None or g_exp <= now_ts + 15:
                fresh = _refresh_transfer_grant_from_peer(cfg, pending["from_owner_id"], pending["manifest_sha256"])
                if fresh is not None:
                    cur_grant = fresh
                    pending["transfer_grant"] = fresh
                    own["pending_cloud_commit"] = pending
                    save_ownership(own)
        ok, msg, cstate = commit_cloud_p2p_transfer(
            cfg,
            new_owner_id=my_id,
            new_owner_name=cfg["node_name"],
            expected_epoch=c_epoch,
            manifest_sha256=pending["manifest_sha256"],
            from_owner_id=pending["from_owner_id"],
            transfer_grant=cur_grant,
        )
        if not ok and ("expired" in str(msg).lower() or "already been used" in str(msg).lower() or "transfer_grant" in str(msg).lower()):
            fresh = _refresh_transfer_grant_from_peer(cfg, pending["from_owner_id"], pending["manifest_sha256"])
            if fresh is not None and fresh != cur_grant:
                pending["transfer_grant"] = fresh
                own["pending_cloud_commit"] = pending
                save_ownership(own)
                ok, msg, cstate = commit_cloud_p2p_transfer(
                    cfg,
                    new_owner_id=my_id,
                    new_owner_name=cfg["node_name"],
                    expected_epoch=c_epoch,
                    manifest_sha256=pending["manifest_sha256"],
                    from_owner_id=pending["from_owner_id"],
                    transfer_grant=fresh,
                )
        if not ok:
            return False, msg, own

    own["epoch"] = int(cstate.get("epoch") or own["epoch"])
    if cstate.get("manifest_sha256"):
        own["last_manifest_sha256"] = str(cstate["manifest_sha256"])
    elif pending.get("manifest_sha256"):
        own["last_manifest_sha256"] = str(pending["manifest_sha256"])
    own.pop("pending_cloud_commit", None)
    return True, "OK", save_ownership(own)


def finalize_pending_cloud_commit(cfg: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
    """Publish a locally committed handover to the Cloud lock safely. Safe to call repeatedly."""
    with cluster_mutex(timeout_seconds=10.0):
        return _finalize_pending_cloud_commit_unlocked(cfg)


def perform_handover_to_me(
    cfg: dict[str, Any],
    *,
    expected_owner_id: str = "",
    expected_cloud_epoch: int | None = None,
    progress_cb: Callable[[int, str], None] | None = None,
    backup_mode: str | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    """Execute full safe manual handover from current owner to THIS machine.

    Does not start Minecraft locally (caller starts MC & public providers after commit).
    """
    def progress(pct: int, msg: str) -> None:
        if progress_cb:
            progress_cb(pct, msg)

    if not cfg.get("enabled"):
        return False, "Two-host cluster mode is not enabled/paired yet.", {}
    if not cfg.get("cluster_secret"):
        return False, "Cluster secret missing.", {}

    with cluster_mutex(timeout_seconds=20.0):
        own = load_ownership(cfg)
        my_id = cfg["node_id"]
        local_rt = inspect_minecraft_runtime(
            cfg["server_dir"],
            server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
            tmux_session=cfg.get("tmux_session", "mc-cardboard"),
            mc_port=int(cfg.get("mc_port", 25565)),
        )
        if local_rt["running"]:
            return False, "Local Minecraft is already running on this PC.", own

        owner_id = str(expected_owner_id or own.get("owner_id") or "")
        cloud_epoch_at_start = expected_cloud_epoch
        cloud_snapshot_state: dict[str, Any] | None = None
        if not expected_owner_id:
            from utils.cloud_sync import cloud_configured, fetch_cloud_state
            if cloud_configured(cfg):
                ok_cs, msg_cs, cstate = fetch_cloud_state(cfg)
                if not ok_cs:
                    return False, f"Fail-closed: cannot verify Cloudflare Durable Object lock ({msg_cs})", own
                cloud_snapshot_state = cstate
                c_owner = str(cstate.get("owner_id") or "").strip()
                try:
                    c_epoch = int(cstate.get("epoch") or 0)
                except (TypeError, ValueError):
                    c_epoch = 0
                cloud_epoch_at_start = c_epoch
                if c_owner and (c_owner != owner_id or c_epoch > int(own.get("epoch") or 0)):
                    own["epoch"] = max(int(own.get("epoch") or 1), c_epoch)
                    own["owner_id"] = c_owner
                    own["owner_name"] = str(cstate.get("owner_name") or c_owner)
                    save_ownership(own)
                    owner_id = c_owner

        # In 3+ host P2P clusters, a peer's local ownership pointer can be stale after another
        # pair transferred hosting. Scan reachable peers for any strictly newer epoch first.
        if not expected_owner_id:
            best_epoch = int(own.get("epoch") or 1)
            best_owner = owner_id
            best_owner_name = str(own.get("owner_name") or owner_id)
            for pid, ok_scan, msg_scan, scan_data in query_peers_parallel(
                cfg,
                sorted((cfg.get("peers") or {}).keys()),
                timeout=(1.5, 2.5),
            ):
                if not ok_scan:
                    low_err = str(msg_scan or "").lower()
                    if "http 401" in low_err or "http 403" in low_err or "revoked" in low_err:
                        return False, f"Cluster authentication rejected by peer '{pid}' ({msg_scan}). You may have been kicked or need an updated invite token.", own
                    continue
                s_own = scan_data.get("ownership") or {}
                try:
                    s_epoch = int(s_own.get("epoch") or 0)
                except (TypeError, ValueError):
                    s_epoch = 0
                s_owner = str(s_own.get("owner_id") or "").strip()
                if s_owner and s_epoch > best_epoch:
                    best_epoch = s_epoch
                    best_owner = s_owner
                    best_owner_name = str(s_own.get("owner_name") or s_owner)
            if best_owner and best_owner != owner_id and best_epoch > int(own.get("epoch") or 1):
                if best_owner == my_id and (own.get("pending_handover_commit") or False):
                    _, _, best_pdata = query_peer_status(cfg, owner_id, timeout=5.0)
                    best_p_own = (best_pdata or {}).get("ownership") or {
                        "epoch": best_epoch,
                        "owner_id": my_id,
                        "owner_name": best_owner_name,
                    }
                    return _finalize_pending_handover_to_me_unlocked(
                        cfg,
                        own,
                        owner_id,
                        best_p_own,
                        cloud_epoch_at_start=cloud_epoch_at_start,
                    )
                own["epoch"] = best_epoch
                own["owner_id"] = best_owner
                own["owner_name"] = best_owner_name
                save_ownership(own)
                owner_id = best_owner

        if owner_id == my_id:
            if own.get("pending_cloud_commit"):
                ok_c, msg_c, own = _finalize_pending_cloud_commit_unlocked(cfg)
                if not ok_c:
                    return False, f"Local handover succeeded, but Cloud update failed: {msg_c}. Run 'mcserver on' to retry.", own
            safety = evaluate_local_start_safety(cfg, own, local_rt)
            if safety["can_start"]:
                return True, "This machine is already the verified exclusive host.", own
            return False, safety["reason"], own

        # Step 1-2: Reach current owner, following any higher-epoch owner redirect across 3+ peers
        seen_hops: set[str] = set()
        max_hops = max(5, len(cfg.get("peers") or {}) + 2)
        pdata: dict[str, Any] = {}
        endpoint = ""
        p_own: dict[str, Any] = {}
        p_epoch = int(own.get("epoch") or 1)
        for _ in range(max_hops):
            if owner_id == my_id:
                safety = evaluate_local_start_safety(cfg, own, local_rt)
                if safety["can_start"]:
                    return True, "This machine is already the verified exclusive host.", own
                return False, safety["reason"], own
            if owner_id in seen_hops:
                return False, f"Owner redirect loop detected involving '{owner_id}'.", own
            seen_hops.add(owner_id)
            progress(5, f"Checking current host '{owner_id}'...")
            ok_p, msg_p, pdata = query_peer_status(cfg, owner_id, timeout=8.0)
            if not ok_p:
                if cloud_snapshot_state is not None:
                    c_mc = str(cloud_snapshot_state.get("mc_state") or "stopped")
                    c_sync = str(cloud_snapshot_state.get("sync_state") or "uninitialized")
                    c_msha = str(cloud_snapshot_state.get("manifest_sha256") or "").strip()
                    c_ep = int(cloud_snapshot_state.get("epoch") or 0)
                    if c_mc == "stopped" and c_sync == "synced" and c_msha:
                        from utils.cloud_sync import acquire_cloud_lock, pull_server_from_cloud
                        if str(own.get("last_manifest_sha256") or "") != c_msha:
                            progress(25, f"Owner '{owner_id}' offline; syncing snapshot from Cloud...")
                            ok_pull, msg_pull = pull_server_from_cloud(
                                cfg,
                                manifest_sha256=c_msha,
                                backup_mode=backup_mode,
                                progress_cb=lambda p, m: progress(25 + int(p * 0.65), m),
                            )
                            if not ok_pull:
                                return False, f"Cloud handover pull failed: {msg_pull}", own
                        progress(92, "Acquiring Cloud cluster ownership...")
                        ok_acq, msg_acq, st_acq = acquire_cloud_lock(cfg, expected_epoch=c_ep)
                        if not ok_acq:
                            return False, f"Cloud ownership acquire failed: {msg_acq}", own
                        own["owner_id"] = my_id
                        own["owner_name"] = cfg["node_name"]
                        own["epoch"] = int((st_acq or {}).get("epoch") or (c_ep + 1))
                        own["mc_state"] = "stopped"
                        own["transfer_state"] = "idle"
                        own["pending_new_owner"] = ""
                        own["transfer_id"] = ""
                        own["last_manifest_sha256"] = c_msha
                        append_history(own, "handover_from_cloud_synced", f"from={owner_id} epoch={own['epoch']}")
                        save_ownership(own)
                        return True, f"Ownership transferred via synced Cloud snapshot from '{owner_id}' (epoch {own['epoch']}).", own
                    return (
                        False,
                        f"FAIL-CLOSED: Current host '{owner_id}' is unreachable ({msg_p}) and Cloud state is '{c_mc} | {c_sync}'.\n"
                        "Cannot confirm Minecraft is stopped or synchronize latest world data.\n"
                        "Bring the other PC online (or run 'mcserver sync-push' on it), OR if it is confirmed powered OFF, run: mcserver recover --confirm-peer-offline",
                        own,
                    )
                return (
                    False,
                    f"FAIL-CLOSED: Current host '{owner_id}' is unreachable ({msg_p}).\n"
                    "Cannot confirm Minecraft is stopped or synchronize latest world data.\n"
                    "If the other PC is off/disconnected, bring it online first, OR if it suffered a fatal crash and is confirmed OFF, run: mcserver recover --confirm-peer-offline",
                    own,
                )

            endpoint = str(pdata.get("_endpoint") or "")
            p_own = pdata.get("ownership") or {}
            p_epoch = int(p_own.get("epoch") or 1)
            p_owner = str(p_own.get("owner_id") or owner_id)
            if p_owner == owner_id:
                break
            if p_owner == my_id and p_epoch >= int(own.get("epoch") or 1):
                return _finalize_pending_handover_to_me_unlocked(
                    cfg,
                    own,
                    owner_id,
                    p_own,
                    cloud_epoch_at_start=cloud_epoch_at_start,
                )
            if p_epoch >= int(own.get("epoch") or 1):
                own["epoch"] = p_epoch
                own["owner_id"] = p_owner
                own["owner_name"] = p_own.get("owner_name") or p_owner
                save_ownership(own)
                owner_id = p_owner
                continue
            return False, f"Conflicting ownership reported by '{owner_id}' ({p_owner} @ epoch {p_epoch}).", own
        else:
            return False, f"Could not resolve authoritative owner within {max_hops} hops.", own

        # Reuse transfer_id if resuming an interrupted transfer for this epoch
        reuse_tid = ""
        if (
            p_own.get("transfer_state") == "transferring"
            and p_own.get("pending_new_owner") == my_id
            and p_own.get("transfer_id")
        ):
            reuse_tid = str(p_own["transfer_id"])

        # Step 3-5: Prepare on current owner (stop MC, confirm Java exit, fast safety backup, manifest)
        progress(15, f"Stopping '{owner_id}' & preparing delta manifest...")
        req_port = int(cfg.get("agent_port") or 7842)
        try:
            from utils.cli_pairing import _detect_local_endpoints
            req_eps = _detect_local_endpoints(req_port)
        except Exception:
            req_eps = []
        req_nonce = secrets.token_hex(16)
        status_code, prep = _signed_post(
            cfg,
            endpoint,
            "/v1/cluster/handover/prepare",
            {
                "requester_id": my_id,
                "requester_name": cfg["node_name"],
                "requester_endpoints": req_eps,
                "requester_port": req_port,
                "expected_epoch": p_epoch,
                "transfer_id": reuse_tid,
                "nonce": req_nonce,
            },
            timeout=300.0,
        )
        if status_code != 200 or not prep.get("ok"):
            return False, f"Handover prepare failed on '{owner_id}': {prep.get('msg')}", own

        transfer_id = str(prep["transfer_id"])
        manifest = prep["manifest"]
        if not verify_manifest_digest(manifest):
            _abort_peer_handover(cfg, endpoint, transfer_id)
            return False, "Received corrupted sync manifest from owner; aborting handover.", own

        resp_epoch = int(prep.get("epoch") or p_epoch)
        actual_hmac = str(prep.get("manifest_hmac") or "").strip().lower()
        expected_hmac = sign_handover_manifest_response(
            str(cfg.get("cluster_secret") or ""),
            req_nonce,
            transfer_id,
            resp_epoch,
            str(manifest.get("manifest_sha256") or ""),
        )
        if not actual_hmac or not hmac.compare_digest(actual_hmac, expected_hmac):
            _abort_peer_handover(cfg, endpoint, transfer_id)
            return False, "Handover manifest response failed HMAC verification; aborting handover.", own

        # Step 6: Recover any interrupted prior sync before planning delta against server_dir
        ok_rec, msg_rec = recover_incomplete_sync_rollbacks(cfg["server_dir"])
        if not ok_rec:
            _abort_peer_handover(cfg, endpoint, transfer_id)
            return False, msg_rec, own
        if msg_rec:
            progress(33, msg_rec)
        progress(35, "Computing incremental file delta...")
        try:
            plan = compute_sync_plan(
                manifest,
                cfg["server_dir"],
                cached_manifest=load_manifest_cache(manifest_stat_cache_path(cfg)),
            )
        except Exception as exc:
            _abort_peer_handover(cfg, endpoint, transfer_id)
            return False, f"Cannot plan handover sync for '{cfg['server_dir']}': {exc}", own
        stage_root = staging_dir_for(cfg["server_dir"], transfer_id)
        stage_root.mkdir(parents=True, exist_ok=True)

        to_dl = plan["to_download"]
        total_dl_bytes = max(1, int(plan["download_bytes"]))
        done_bytes = 0
        done_count = 0
        last_pct = -1
        dl_lock = threading.Lock()
        progress(
            40,
            f"Syncing {len(to_dl)} changed file(s) ({round(plan['download_bytes'] / (1024 * 1024), 2)} MB), "
            f"{len(plan['unchanged'])} unchanged...",
        )

        def _fetch_one(item: dict[str, Any]) -> None:
            nonlocal done_bytes, done_count, last_pct
            _download_file_verified(
                cfg,
                endpoint,
                stage_root,
                item["path"],
                int(item["size"]),
                str(item["sha256"]),
            )
            with dl_lock:
                done_bytes += int(item["size"])
                done_count += 1
                pct = 40 + int((done_bytes / total_dl_bytes) * 40)
                if pct != last_pct or done_count == len(to_dl):
                    last_pct = pct
                    progress(pct, f"Downloaded & verified {done_count}/{len(to_dl)} file(s)...")

        try:
            if len(to_dl) > 1:
                workers = min(8, len(to_dl))
                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                    futs = [pool.submit(_fetch_one, item) for item in to_dl]
                    for fut in concurrent.futures.as_completed(futs):
                        fut.result()
            elif to_dl:
                _fetch_one(to_dl[0])
        except Exception as e:
            # Do NOT abort peer or discard staging on download interruption so next retry can resume already-verified files!
            return (
                False,
                f"Synchronization interrupted ({e}). Local server files were NOT modified and '{owner_id}' still holds ownership. Retry 'mcserver on' to resume, or have '{owner_id}' run 'mcserver handover-abort' to cancel.",
                own,
            )

        # Create local pre-sync safety backup before overwriting existing local changes
        try:
            backup_manager.run_pre_sync_backup(
                cfg,
                cfg["server_dir"],
                plan,
                transfer_id=transfer_id,
                backup_mode=backup_mode,
                progress_cb=lambda p, m: progress(80 + int(p * 0.06), m),
            )
        except Exception as e:
            _abort_peer_handover(cfg, endpoint, transfer_id)
            return False, f"Local pre-sync safety backup failed (aborted before touching local files): {e}", own

        # Step 7: Atomically apply & verify destination integrity
        progress(86, "Applying updates & verifying files...")
        ok_apply, apply_msg = apply_staged_sync(
            cfg["server_dir"],
            transfer_id,
            manifest,
            plan,
            progress_cb=lambda p, m: progress(86 + int(p * 0.08), m),
        )
        if not ok_apply:
            _abort_peer_handover(cfg, endpoint, transfer_id)
            return False, apply_msg, own
        record_applied_manifest_cache(cfg["server_dir"], manifest_stat_cache_path(cfg), manifest)

        # Step 8: Atomically commit exclusive ownership transfer E -> E + 1
        progress(94, "Transferring exclusive host ownership...")
        pending_ho: dict[str, Any] = {
            "from_owner_id": owner_id,
            "transfer_id": transfer_id,
            "expected_epoch": p_epoch,
            "manifest_sha256": manifest["manifest_sha256"],
        }
        if cloud_epoch_at_start is not None:
            pending_ho["expected_cloud_epoch"] = int(cloud_epoch_at_start)
        own["pending_handover_commit"] = pending_ho
        save_ownership(own)

        commit_code = 0
        commit_resp: dict[str, Any] = {}
        commit_exc: Exception | None = None
        try:
            commit_code, commit_resp = _signed_post(
                cfg,
                endpoint,
                "/v1/cluster/handover/commit",
                {
                    "new_owner_id": my_id,
                    "new_owner_name": cfg["node_name"],
                    "transfer_id": transfer_id,
                    "expected_epoch": p_epoch,
                    "manifest_sha256": manifest["manifest_sha256"],
                },
                timeout=30.0,
            )
        except Exception as exc:
            commit_exc = exc

        if commit_exc is not None or commit_code != 200 or not commit_resp.get("ok"):
            # Reply may have been lost after peer A already committed to us; verify peer state before failing.
            ok_chk, _, pdata_chk = query_peer_status(cfg, owner_id, timeout=5.0)
            if ok_chk:
                p_own_chk = (pdata_chk or {}).get("ownership") or {}
                try:
                    chk_epoch = int(p_own_chk.get("epoch") or 0)
                except (TypeError, ValueError):
                    chk_epoch = 0
                if str(p_own_chk.get("owner_id") or "") == my_id and chk_epoch > p_epoch:
                    ok_rec, msg_rec, rec_own = _finalize_pending_handover_to_me_unlocked(
                        cfg,
                        own,
                        owner_id,
                        p_own_chk,
                        cloud_epoch_at_start=cloud_epoch_at_start,
                    )
                    if not ok_rec:
                        return False, msg_rec, rec_own
                    progress(100, f"Handover complete: {apply_msg}")
                    return True, apply_msg, rec_own

            err_detail = str(commit_exc) if commit_exc is not None else str(commit_resp.get("msg") or f"HTTP {commit_code}")
            return (
                False,
                f"Ownership commit failed on '{owner_id}' ({err_detail}). "
                "Local files are synchronized; retry 'mcserver on' to verify or complete ownership commit.",
                own,
            )

        new_own = dict(commit_resp["ownership"]) if isinstance(commit_resp.get("ownership"), dict) else dict(own)
        for _stale_k in (
            "pending_handover_commit",
            "pending_cloud_sync",
            "last_cloud_sync_error",
            "last_cloud_sync_error_at",
            "pending_cloud_recover",
            "pending_cloud_commit",
            "paused_providers",
            "paused_mode",
            "requested_providers",
            "paused_force",
            "paused_until_epoch",
            "paused_at_utc",
            "last_pause_expired_at",
        ):
            new_own.pop(_stale_k, None)
        from utils.cloud_sync import cloud_configured
        if cloud_configured(cfg):
            # Saved together with ownership so a crash or network error can be retried safely.
            pending_info: dict[str, Any] = {
                "from_owner_id": owner_id,
                "manifest_sha256": manifest["manifest_sha256"],
            }
            if cloud_epoch_at_start is not None:
                pending_info["expected_cloud_epoch"] = int(cloud_epoch_at_start)
            if isinstance(commit_resp.get("transfer_grant"), dict):
                pending_info["transfer_grant"] = commit_resp["transfer_grant"]
            new_own["pending_cloud_commit"] = pending_info
        save_ownership(new_own)

        ok_c, msg_c, new_own = _finalize_pending_cloud_commit_unlocked(cfg)
        if not ok_c:
            return False, f"Local handover succeeded, but Cloud update failed: {msg_c}. Run 'mcserver on' to retry.", new_own

        progress(100, f"Handover complete: {apply_msg}")
        return True, apply_msg, new_own


def _refuse_if_peer_online_for_recovery(
    cfg: dict[str, Any],
    peer_id: str,
    own: dict[str, Any],
) -> tuple[bool, str, dict[str, Any]] | None:
    """Return a fail-closed refusal tuple if peer_id is reachable, else None."""
    pid = str(peer_id or "").strip()
    if not pid or pid == str(cfg.get("node_id") or ""):
        return None
    ok_p, _, pdata = query_peer_status(cfg, pid, timeout=3.0)
    if not ok_p:
        return None
    p_run = pdata.get("runtime") or {}
    if p_run.get("running"):
        return (
            False,
            f"REFUSED: Peer '{pid}' is ONLINE and running Minecraft! Use normal handover ('mcserver on') instead.",
            own,
        )
    return (
        False,
        f"REFUSED: Peer '{pid}' is ONLINE. Use normal handover ('mcserver on') so world data is safely synced.",
        own,
    )


def _sync_newer_cloud_snapshot_before_recover(
    cfg: dict[str, Any],
    own: dict[str, Any],
    *,
    confirm_peer_offline: bool = False,
) -> tuple[bool, str, dict[str, Any], int, str, bool]:
    """Ensure break-glass recovery pulls any newer Cloud snapshot before updating the lock."""
    from utils.cloud_sync import fetch_cloud_state, pull_server_from_cloud

    ok_cs, msg_cs, cstate = fetch_cloud_state(cfg)
    if not ok_cs:
        return (
            False,
            f"Fail-closed: cannot verify Cloud state during break-glass recovery ({msg_cs}).",
            own,
            0,
            str(own.get("last_manifest_sha256") or "").strip(),
            False,
        )

    c_sha = str(cstate.get("manifest_sha256") or "").strip()
    c_sync_state = str(cstate.get("sync_state") or "").strip().lower()
    try:
        c_ep = int(cstate.get("epoch") or 0)
    except (TypeError, ValueError):
        c_ep = 0

    c_owner = str(cstate.get("owner_id") or "").strip()
    c_mc_state = str(cstate.get("mc_state") or "stopped").strip().lower()
    my_id = str(cfg.get("node_id") or "").strip()
    if c_owner and c_owner != my_id:
        refusal_cloud_owner = _refuse_if_peer_online_for_recovery(cfg, c_owner, own)
        if refusal_cloud_owner is not None:
            return (
                False,
                refusal_cloud_owner[1],
                own,
                c_ep,
                str(own.get("last_manifest_sha256") or "").strip(),
                False,
            )
        if c_mc_state == "running" and not confirm_peer_offline:
            return (
                False,
                f"REFUSED: Cloud reports '{c_owner}' is actively running Minecraft (epoch {c_ep}). "
                "Stop it there or use normal handover so world data is not split.",
                own,
                c_ep,
                str(own.get("last_manifest_sha256") or "").strip(),
                False,
            )

    local_sha = str(own.get("last_manifest_sha256") or "").strip()
    pending_ho = own.get("pending_handover_commit")
    pending_ho_sha = str(pending_ho.get("manifest_sha256") or "").strip() if isinstance(pending_ho, dict) else ""
    if pending_ho_sha:
        exp_raw = pending_ho.get("expected_cloud_epoch") if isinstance(pending_ho, dict) else None
        stale_ho = exp_raw is None
        if not stale_ho:
            try:
                stale_ho = c_ep > int(exp_raw)
            except (TypeError, ValueError):
                stale_ho = True
        if stale_ho:
            pending_ho_sha = ""
            own.pop("pending_handover_commit", None)
    recovery_sha = pending_ho_sha or local_sha

    should_pull = False
    if c_sha and c_sha != recovery_sha:
        if pending_ho_sha:
            # Non-stale pending_handover_commit holds a verified P2P-applied world; never overwrite it with older Cloud snapshot.
            should_pull = False
        else:
            should_pull = c_sync_state == "synced" or c_ep >= int(own.get("epoch") or 0) or not recovery_sha

    pulled = False
    if should_pull:
        ok_pull, msg_pull = pull_server_from_cloud(cfg, manifest_sha256=c_sha)
        if not ok_pull:
            return (
                False,
                f"Cloud holds a newer world snapshot ({c_sha[:12]}), but download failed: {msg_pull}",
                own,
                c_ep,
                recovery_sha,
                False,
            )
        recovery_sha = c_sha
        own["last_manifest_sha256"] = c_sha
        own.pop("pending_handover_commit", None)
        save_ownership(own)
        pulled = True

    return True, "OK", own, c_ep, recovery_sha, pulled


def recover_ownership(
    cfg: dict[str, Any],
    *,
    confirm_peer_offline: bool = False,
) -> tuple[bool, str, dict[str, Any]]:
    """Explicit break-glass ownership recovery when the previous owner suffered hardware loss."""
    with cluster_mutex(timeout_seconds=10.0):
        own = load_ownership(cfg)
        my_id = cfg["node_id"]
        owner_id = str(own.get("owner_id") or "")

        if owner_id == my_id:
            from utils.cloud_sync import cloud_configured, recover_cloud_lock

            pending_commit = own.get("pending_cloud_commit")
            pending_recover = own.get("pending_cloud_recover")
            needs_cloud = bool(pending_commit or pending_recover)
            if needs_cloud and cloud_configured(cfg):
                prev_owner = ""
                if isinstance(pending_commit, dict):
                    prev_owner = str(pending_commit.get("from_owner_id") or "").strip()
                if not prev_owner and isinstance(pending_recover, dict):
                    prev_owner = str(pending_recover.get("from_owner_id") or "").strip()
                refusal = _refuse_if_peer_online_for_recovery(cfg, prev_owner, own)
                if refusal is not None:
                    return refusal
                if not confirm_peer_offline:
                    if pending_commit:
                        return (
                            False,
                            "Cloud ownership update is still pending. Run 'mcserver on' to retry safely, "
                            "or run 'mcserver recover --confirm-peer-offline' if the previous host is confirmed OFF.",
                            own,
                        )
                    return (
                        False,
                        "Cloud break-glass recovery is still pending. Run 'mcserver recover --confirm-peer-offline' "
                        "only after verifying the previous host is powered OFF.",
                        own,
                    )
                recovery_sha = str(own.get("last_manifest_sha256") or "").strip()
                if isinstance(pending_commit, dict) and pending_commit.get("manifest_sha256"):
                    recovery_sha = str(pending_commit["manifest_sha256"]).strip()
                elif isinstance(pending_recover, dict) and pending_recover.get("manifest_sha256"):
                    recovery_sha = str(pending_recover["manifest_sha256"]).strip()
                if not pending_commit:
                    ok_sync, msg_sync, own, _, recovery_sha, _ = _sync_newer_cloud_snapshot_before_recover(
                        cfg, own, confirm_peer_offline=confirm_peer_offline
                    )
                    if not ok_sync:
                        return False, msg_sync, own
                ok_rc, msg_rc, rc_state = recover_cloud_lock(cfg, manifest_sha256=recovery_sha)
                if not ok_rc:
                    return False, f"Cloud lock recovery failed: {msg_rc}", own
                own.pop("pending_cloud_commit", None)
                own.pop("pending_cloud_recover", None)
                own.pop("pending_handover_commit", None)
                own["transfer_state"] = "idle"
                own["pending_new_owner"] = ""
                own["transfer_id"] = ""
                if recovery_sha:
                    own["last_manifest_sha256"] = recovery_sha
                if isinstance(rc_state, dict) and rc_state.get("epoch") is not None:
                    own["epoch"] = int(rc_state["epoch"])
                append_history(own, "break_glass_cloud_retry", f"finalized Cloud recovery at epoch {own.get('epoch')}")
                save_ownership(own)
                return True, f"Recovered pending Cloud lock ownership to '{my_id}' at epoch {own.get('epoch')}.", own

            had_pending = (
                own.pop("pending_cloud_commit", None) is not None
                or own.pop("pending_cloud_recover", None) is not None
                or own.pop("pending_handover_commit", None) is not None
            )
            if own.get("transfer_state") != "idle" or had_pending:
                own["transfer_state"] = "idle"
                own["pending_new_owner"] = ""
                own["transfer_id"] = ""
                append_history(own, "recover_local_transfer_reset", "cleared stuck transfer_state")
                save_ownership(own)
            return True, "Local ownership state cleaned.", own

        # Always check if the previous owner OR any other reachable active peer is running/newer!
        refusal = _refuse_if_peer_online_for_recovery(cfg, owner_id, own)
        if refusal is not None:
            return refusal
        revoked_rec = {str(x).strip() for x in (cfg.get("revoked_peers") or []) if str(x).strip()}
        local_ep_rec = int(own.get("epoch") or 1)
        for other_pid in (cfg.get("peers") or {}).keys():
            if other_pid in (my_id, owner_id) or other_pid in revoked_rec:
                continue
            ok_op, _, opdata = query_peer_status(cfg, other_pid, timeout=3.0)
            if ok_op:
                op_rt = opdata.get("runtime") if isinstance(opdata.get("runtime"), dict) else {}
                op_own = opdata.get("ownership") if isinstance(opdata.get("ownership"), dict) else {}
                try:
                    op_ep = int(op_own.get("epoch") or 0)
                except (TypeError, ValueError):
                    op_ep = 0
                if op_rt.get("running"):
                    return (
                        False,
                        f"REFUSED: Peer '{other_pid}' is ONLINE and running Minecraft. Use normal handover ('mcserver on').",
                        own,
                    )
                if op_ep > local_ep_rec:
                    return (
                        False,
                        f"REFUSED: Peer '{other_pid}' is ONLINE with newer epoch {op_ep} (> local {local_ep_rec}). Run 'mcserver on' to sync safely.",
                        own,
                    )

        if not confirm_peer_offline:
            return (
                False,
                f"Peer '{owner_id}' is unreachable. To prevent split-brain, break-glass recovery requires '--confirm-peer-offline' after physically verifying '{owner_id}' is powered off.",
                own,
            )

        from utils.cloud_sync import cloud_configured, recover_cloud_lock
        use_cloud = cloud_configured(cfg)
        c_ep_seen = 0
        recovery_sha = str(own.get("last_manifest_sha256") or "").strip()
        pending_ho = own.get("pending_handover_commit")
        if isinstance(pending_ho, dict) and pending_ho.get("manifest_sha256"):
            recovery_sha = str(pending_ho["manifest_sha256"]).strip()
        pulled_from_cloud = False
        if use_cloud:
            ok_sync, msg_sync, own, c_ep_seen, recovery_sha, pulled_from_cloud = _sync_newer_cloud_snapshot_before_recover(
                cfg, own, confirm_peer_offline=confirm_peer_offline
            )
            if not ok_sync:
                return False, msg_sync, own

        new_epoch = max(int(own.get("epoch") or 1), c_ep_seen) + 1
        own["epoch"] = new_epoch
        own["owner_id"] = my_id
        own["owner_name"] = cfg["node_name"]
        own["mc_state"] = "stopped"
        own["mc_pid"] = None
        own["transfer_state"] = "idle"
        own["transfer_id"] = ""
        own["pending_new_owner"] = ""
        if recovery_sha:
            own["last_manifest_sha256"] = recovery_sha
        own.pop("pending_handover_commit", None)
        if use_cloud:
            own["pending_cloud_recover"] = {"from_owner_id": owner_id}
        append_history(own, "break_glass_recovery", f"claimed from unreachable {owner_id} at epoch {new_epoch}")
        save_ownership(own)
        if use_cloud:
            cloud_rec_sha = recovery_sha if pulled_from_cloud else ""
            ok_rc, msg_rc, rc_state = recover_cloud_lock(cfg, manifest_sha256=cloud_rec_sha)
            if not ok_rc:
                return (
                    False,
                    f"Local ownership recovered to '{my_id}' at epoch {new_epoch}, but Cloud lock recovery failed: {msg_rc}. "
                    "Re-run 'mcserver recover --confirm-peer-offline' to retry Cloud recovery.",
                    own,
                )
            own.pop("pending_cloud_commit", None)
            own.pop("pending_cloud_recover", None)
            if isinstance(rc_state, dict) and rc_state.get("epoch") is not None:
                own["epoch"] = int(rc_state["epoch"])
            save_ownership(own)
        return (
            True,
            (
                f"Recovered ownership to '{my_id}' at epoch {new_epoch} and synchronized latest Cloud world ({recovery_sha[:12]})."
                if pulled_from_cloud
                else f"Recovered ownership to '{my_id}' at epoch {new_epoch}. Note: any unsynced progress on '{owner_id}' since last handover is NOT present locally."
            ),
            own,
        )


def abort_stuck_handover(
    cfg: dict[str, Any],
    *,
    force: bool = False,
) -> tuple[bool, str, dict[str, Any]]:
    """Safely clear an interrupted handover (`transferring` / `preparing`) after verifying peer did not commit."""
    from utils.cloud_sync import cloud_configured, fetch_cloud_state

    with cluster_mutex(timeout_seconds=10.0):
        own = load_ownership(cfg)
        my_id = str(cfg["node_id"])
        owner_id = str(own.get("owner_id") or "")
        cur_epoch = int(own.get("epoch") or 1)
        tstate = str(own.get("transfer_state") or "idle")
        pending_target = str(own.get("pending_new_owner") or "").strip()

        if owner_id == my_id:
            if tstate == "idle":
                return True, "No active or interrupted handover on this host.", own
            if not force:
                if cloud_configured(cfg):
                    ok_cs, msg_cs, cstate = fetch_cloud_state(cfg)
                    if not ok_cs:
                        return (
                            False,
                            f"Cannot verify Cloud lock state ({msg_cs}). Check connectivity or run 'mcserver handover-abort --force' if peer did not finish.",
                            own,
                        )
                    c_owner = str(cstate.get("owner_id") or "")
                    c_ep = int(cstate.get("epoch") or 0)
                    if c_ep > cur_epoch or (c_owner and c_owner != my_id):
                        return (
                            False,
                            f"Refusing abort: Cloud already shows '{c_owner}' as owner (epoch {c_ep}). Run 'mcserver status' / 'mcserver on' instead.",
                            own,
                        )
                if pending_target and pending_target != my_id:
                    ok_p, msg_p, pdata = query_peer_status(cfg, pending_target, timeout=5.0)
                    if not ok_p:
                        return (
                            False,
                            f"Pending peer '{pending_target}' is unreachable ({msg_p}). Confirm they cancelled 'mcserver on', then run 'mcserver handover-abort --force'.",
                            own,
                        )
                    p_own = pdata.get("ownership") or {}
                    p_owner = str(p_own.get("owner_id") or "")
                    p_ep = int(p_own.get("epoch") or 0)
                    p_pending_commit = bool(p_own.get("pending_handover_commit"))
                    if (p_owner == pending_target and p_ep >= cur_epoch) or p_pending_commit:
                        return (
                            False,
                            f"Refusing abort: '{pending_target}' already holds ownership or has a pending handover commit (epoch {p_ep}).",
                            own,
                        )
            own["transfer_state"] = "idle"
            own["pending_new_owner"] = ""
            own["transfer_id"] = ""
            append_history(own, "handover_aborted_local", f"prev_state={tstate} target={pending_target or '?'} force={force}")
            save_ownership(own)
            return True, f"Cleared interrupted handover ({tstate}) safely. You can run 'mcserver on' now.", own

        # Non-owner node clearing local pending state if owner still holds ownership
        if tstate == "idle" and not own.get("pending_handover_commit"):
            return True, "No interrupted handover state on this host.", own
        tid = str(own.get("transfer_id") or (own.get("pending_handover_commit") or {}).get("transfer_id") or "")
        if not force and owner_id:
            ok_p, msg_p, pdata = query_peer_status(cfg, owner_id, timeout=5.0)
            if not ok_p:
                return (
                    False,
                    f"Owner '{owner_id}' is unreachable ({msg_p}). Re-run 'mcserver handover-abort --force' to clear local handover state.",
                    own,
                )
            p_own = pdata.get("ownership") or {}
            if str(p_own.get("owner_id") or "") == my_id:
                return (
                    False,
                    f"Owner '{owner_id}' already committed ownership to you! Run 'mcserver on' to finish cleanly.",
                    own,
                )
            ep = str(pdata.get("_endpoint") or "")
            if ep and tid:
                _abort_peer_handover(cfg, ep, tid)
        own["transfer_state"] = "idle"
        own["pending_new_owner"] = ""
        own["transfer_id"] = ""
        own.pop("pending_handover_commit", None)
        append_history(own, "handover_aborted_peer_reset", f"owner={owner_id} force={force}")
        save_ownership(own)
        return True, "Cleared local interrupted handover state.", own
