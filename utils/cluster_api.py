from __future__ import annotations

import hmac
import json
import os
import platform
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from utils import backup_manager
from utils.cluster_state import (
    CorruptStateError,
    LOCAL_TOKEN_HEADER,
    NODE_PUBKEY_HEADER,
    NODE_SIG_HEADER,
    append_history,
    cluster_mutex,
    get_cluster_state_dir,
    get_or_create_local_token,
    get_startup_timeout_seconds,
    has_cluster_perm,
    is_console_allowed,
    is_console_command_allowed,
    load_cluster_config,
    load_ownership,
    merge_remote_peers,
    save_cluster_config,
    save_ownership,
    sync_local_server_port_files,
    verify_cluster_ed25519,
    verify_cluster_headers,
    verify_permission_policy,
)
from utils.handover import (
    handle_handover_abort,
    handle_handover_commit,
    handle_handover_prepare,
    handle_handover_transfer_grant,
)
from utils.process_guard import inspect_minecraft_runtime, pid_alive, wait_for_minecraft_stopped
from utils.providers_win import WindowsProviderManager
from utils.sync_manifest import (
    _world_dir_names,
    build_manifest,
    compute_local_stat_fingerprint,
    has_local_stat_changes,
    load_manifest_cache,
    manifest_stat_cache_path,
    save_manifest_cache,
    validate_rel_posix,
)

win_providers = WindowsProviderManager()
_SENSITIVE_CONSOLE_CMDS = {"login", "l", "register", "reg", "changepassword", "changepass", "cp"}


def _sanitize_console_cmd_for_history(cmd: str, max_len: int = 80) -> str:
    cleaned = "".join(ch if ch.isprintable() else "?" for ch in str(cmd or "").strip())
    if not cleaned:
        return ""
    first_tok = cleaned.split(None, 1)[0]
    verb = first_tok.lstrip("/").lower().split(":")[-1]
    if verb in _SENSITIVE_CONSOLE_CMDS:
        return f"{first_tok} [redacted]"
    if len(cleaned) > max_len:
        return cleaned[: max_len - 1] + "…"
    return cleaned


def _record_local_history(cfg: dict[str, Any], event: str, detail: str = "") -> None:
    try:
        with cluster_mutex(timeout_seconds=5.0):
            own = load_ownership(cfg)
            append_history(own, event, detail)
            save_ownership(own)
    except Exception:
        pass
_local_op_lock = threading.Lock()
_active_ops_lock = threading.Lock()
_active_ops: dict[str, dict[str, Any]] = {}


def set_active_operation(
    state_dir: str | Path,
    *,
    state: str = "idle",
    detail: str = "",
    ttl_s: float = 25.0,
    owner_pid: int | None = None,
) -> dict[str, Any]:
    key = str(Path(state_dir).expanduser().resolve())
    norm_state = str(state or "idle").strip().lower() or "idle"
    now = time.time()
    with _active_ops_lock:
        if norm_state == "idle":
            _active_ops.pop(key, None)
            return {"state": "idle", "detail": "", "elapsed_s": 0}
        prev = _active_ops.get(key)
        started_at = float(prev["started_at"]) if (prev and prev.get("started_at")) else now
        pid_val: int | None = None
        if owner_pid is not None:
            try:
                cand_pid = int(owner_pid)
                if cand_pid > 0:
                    pid_val = cand_pid
            except (TypeError, ValueError):
                pid_val = None
        elif prev and prev.get("owner_pid") and str(prev.get("state") or "") == norm_state:
            pid_val = int(prev["owner_pid"])
        entry: dict[str, Any] = {
            "state": norm_state,
            "detail": str(detail or "").strip()[:140],
            "started_at": started_at,
            "expires_at": now + max(5.0, min(120.0, float(ttl_s or 25.0))),
        }
        if pid_val is not None:
            entry["owner_pid"] = pid_val
        _active_ops[key] = entry
        return {
            "state": entry["state"],
            "detail": entry["detail"],
            "elapsed_s": max(0, int(now - started_at)),
        }


def get_active_operation(state_dir: str | Path) -> dict[str, Any]:
    key = str(Path(state_dir).expanduser().resolve())
    now = time.time()
    with _active_ops_lock:
        entry = _active_ops.get(key)
        if not entry:
            return {"state": "idle", "detail": "", "elapsed_s": 0}
        if now > float(entry.get("expires_at") or 0):
            _active_ops.pop(key, None)
            return {"state": "idle", "detail": "", "elapsed_s": 0}
        op_pid = entry.get("owner_pid")
        if op_pid is not None and not pid_alive(int(op_pid)):
            _active_ops.pop(key, None)
            return {"state": "idle", "detail": "", "elapsed_s": 0}
        return {
            "state": str(entry.get("state") or "idle"),
            "detail": str(entry.get("detail") or ""),
            "elapsed_s": max(0, int(now - float(entry.get("started_at") or now))),
        }


MAX_REQUEST_BODY_BYTES = 2 * 1024 * 1024


class PayloadTooLargeError(ValueError):
    pass


class InvalidContentLengthError(ValueError):
    pass


def _is_loopback(client_address: Any) -> bool:
    ip = str(client_address[0] if client_address else "")
    return ip in ("127.0.0.1", "::1", "localhost")


def _is_loopback_host_header(handler) -> bool:
    raw_host = str(handler.headers.get("Host") or "").strip().lower()
    if not raw_host:
        return False
    if raw_host.startswith("["):
        end = raw_host.find("]")
        host_only = raw_host[: end + 1] if end != -1 else raw_host
    else:
        host_only = raw_host.rsplit(":", 1)[0]
    return host_only in ("127.0.0.1", "localhost", "[::1]", "::1")


def verify_local_request(handler, expected_token: str | None = None) -> tuple[bool, int, str]:
    """Authenticate local `/v1/local/*` requests against loopback, browser CSRF/Origin, DNS rebinding, and token."""
    if not _is_loopback(handler.client_address):
        return False, 403, "Loopback access only"
    if handler.headers.get("Origin") is not None:
        return False, 403, "Cross-origin browser requests are forbidden"
    if not _is_loopback_host_header(handler):
        return False, 403, "Host header must be loopback"
    token = expected_token if expected_token is not None else get_or_create_local_token()
    provided = str(handler.headers.get(LOCAL_TOKEN_HEADER, "") or "")
    if not token or not hmac.compare_digest(provided, token):
        return False, 401, "Missing or invalid local API token"
    return True, 200, "OK"


def _require_local_auth(handler, expected_token: str | None = None) -> bool:
    ok, code, msg = verify_local_request(handler, expected_token=expected_token)
    if not ok:
        _send_json(handler, {"ok": False, "msg": msg}, code=code)
        return False
    return True


def _send_json(handler, data: dict[str, Any], code: int = 200) -> None:
    body = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _read_raw_body(handler, max_bytes: int = MAX_REQUEST_BODY_BYTES) -> bytes:
    raw_len = handler.headers.get("Content-Length", "0")
    try:
        length = int(raw_len or 0)
    except (TypeError, ValueError) as exc:
        raise InvalidContentLengthError("Invalid Content-Length header") from exc
    if length < 0:
        raise InvalidContentLengthError("Negative Content-Length header")
    if length == 0:
        return b""
    if length > max_bytes:
        raise PayloadTooLargeError(f"Request body exceeds {max_bytes} byte limit")
    return handler.rfile.read(length)


def _verify_cluster_auth(handler, method: str, path: str, body_bytes: bytes = b"") -> tuple[bool, dict[str, Any]]:
    cfg = load_cluster_config()
    if not cfg.get("enabled"):
        _send_json(handler, {"ok": False, "msg": "Cluster mode not enabled on this host"}, code=403)
        return False, cfg
    ok, msg = verify_cluster_headers(cfg.get("cluster_secret", ""), method, path, handler.headers, body_bytes)
    if not ok:
        _send_json(handler, {"ok": False, "msg": msg}, code=401)
        return False, cfg
    sender = str(handler.headers.get("X-MC-Cluster-Sender") or "").strip()
    if not sender:
        _send_json(handler, {"ok": False, "msg": "Missing X-MC-Cluster-Sender header"}, code=401)
        return False, cfg
    if sender in (cfg.get("revoked_peers") or []):
        _send_json(handler, {"ok": False, "msg": f"Peer '{sender}' has been revoked from this cluster"}, code=403)
        return False, cfg
    return True, cfg


def peer_has_unsynced_local_changes(
    cfg: dict[str, Any],
    own: dict[str, Any],
    rt: dict[str, Any],
) -> bool:
    """Fast O(stat) check for whether this stopped owner host has unpushed offline mod/config edits."""
    if not cfg.get("enabled") or rt.get("running"):
        return False
    if own.get("owner_id") != cfg.get("node_id") or own.get("mc_state") != "stopped" or own.get("transfer_state") != "idle":
        return False
    synced_sha = str(own.get("last_manifest_sha256") or "")
    cache_data = load_manifest_cache(manifest_stat_cache_path(cfg))
    return has_local_stat_changes(
        cfg["server_dir"],
        cache_data,
        expected_manifest_sha=synced_sha,
    )


DEFAULT_PAUSE_TIMEOUT_SECONDS = 900


def get_pause_timeout_seconds() -> int:
    raw = str(os.environ.get("MC_PAUSE_TIMEOUT_SECONDS") or "").strip()
    if raw:
        try:
            return max(1, int(raw))
        except (TypeError, ValueError):
            pass
    return DEFAULT_PAUSE_TIMEOUT_SECONDS


class OfflineAutoSyncWatcher:
    """Background watcher that auto-pushes offline mod/config edits to Cloud once settled."""

    def __init__(self, mc_server) -> None:
        self.mc_server = mc_server
        self._last_dirty_fp: str = ""
        self._settled_ticks: int = 0
        self._mem_cache_sig: tuple[str, int, int] | None = None
        self._mem_cache_data: dict[str, Any] | None = None

    def _get_cached_manifest(self, cache_path: Path) -> dict[str, Any] | None:
        try:
            st = cache_path.stat()
            sig = (str(cache_path), int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1_000_000_000))), int(st.st_size))
        except OSError:
            self._mem_cache_sig = None
            self._mem_cache_data = None
            return None
        if self._mem_cache_sig == sig and self._mem_cache_data is not None:
            return self._mem_cache_data
        data = load_manifest_cache(cache_path)
        if data is not None:
            self._mem_cache_sig = sig
            self._mem_cache_data = data
        return data

    def _expire_paused_session_if_due(self) -> str:
        from utils.cloud_sync import cloud_configured, mark_cloud_stopped, push_server_to_cloud, redact_cloud_secrets

        try:
            cfg = load_cluster_config()
            own = load_ownership(cfg)
        except Exception:
            return ""
        if str(own.get("mc_state") or "") != "paused" or own.get("paused_force"):
            return ""
        until_raw = own.get("paused_until_epoch")
        if until_raw is None:
            return ""
        try:
            until_ts = float(until_raw)
        except (TypeError, ValueError):
            return ""
        if time.time() < until_ts or self.mc_server.is_running():
            return ""

        state_dir = get_cluster_state_dir()
        if str(get_active_operation(state_dir).get("state") or "idle") != "idle":
            return "busy"
        if not _local_op_lock.acquire(blocking=False):
            return "busy"
        expired_cloud_push = False
        try:
            with cluster_mutex(timeout_seconds=2.0):
                cfg = load_cluster_config()
                own = load_ownership(cfg)
                if str(own.get("mc_state") or "") != "paused" or own.get("paused_force"):
                    return ""
                until_cur = own.get("paused_until_epoch")
                if until_cur is None or time.time() < float(until_cur):
                    return ""
                if self.mc_server.is_running():
                    return ""
                rt = inspect_minecraft_runtime(
                    cfg["server_dir"],
                    server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
                    tmux_session=cfg.get("tmux_session", "mc-cardboard"),
                    mc_port=int(cfg.get("mc_port", 25565)),
                    vc_port=int(cfg.get("voicechat_port", 24454)),
                )
                if rt["running"]:
                    return ""
                win_providers.stop_all()
                own["mc_state"] = "stopped"
                own["mc_pid"] = None
                own["active_providers"] = []
                own["joining_addresses"] = {}
                own["last_pause_expired_at"] = time.time()
                own.pop("paused_providers", None)
                own.pop("paused_mode", None)
                own.pop("requested_providers", None)
                own.pop("paused_force", None)
                own.pop("paused_until_epoch", None)
                own.pop("paused_at_utc", None)
                expired_cloud_push = bool(cfg.get("enabled") and cloud_configured(cfg))
                if expired_cloud_push:
                    own["pending_cloud_sync"] = True
                append_history(own, "pause_expired_shutdown", "auto-stopped providers after pause timeout")
                save_ownership(own)

            cloud_sync_ok = True
            cloud_sync_err = ""
            if expired_cloud_push:
                cloud_sync_ok = False
                set_active_operation(state_dir, state="pushing_cloud", detail="Syncing expired pause session to Cloud", owner_pid=os.getpid())
                try:
                    ok_ms, msg_ms, cs_stopped = mark_cloud_stopped(cfg)
                    if not ok_ms:
                        cloud_sync_err = f"mark-stopped failed: {msg_ms}"
                    else:
                        push_kw: dict[str, Any] = {
                            "backup_file": str(own.get("last_backup_file") or ""),
                            "progress_cb": lambda _p, _m: set_active_operation(
                                state_dir,
                                state="pushing_cloud",
                                detail="Syncing expired pause session to Cloud",
                                owner_pid=os.getpid(),
                            ),
                        }
                        if isinstance(cs_stopped, dict) and cs_stopped.get("epoch") is not None:
                            push_kw["expected_epoch"] = int(cs_stopped["epoch"])
                        ok_p, msg_p, cstate2 = push_server_to_cloud(cfg, **push_kw)
                        if ok_p:
                            cloud_sync_ok = True
                            with cluster_mutex(timeout_seconds=10.0):
                                own2 = load_ownership(cfg)
                                own2["epoch"] = int(cstate2.get("epoch") or own2.get("epoch") or 1)
                                own2["last_manifest_sha256"] = str(cstate2.get("manifest_sha256") or "")
                                own2.pop("pending_cloud_sync", None)
                                own2.pop("last_cloud_sync_error", None)
                                own2.pop("last_cloud_sync_error_at", None)
                                save_ownership(own2)
                        else:
                            cloud_sync_err = str(msg_p or "Cloud push failed")
                except Exception as exc_sync:
                    cloud_sync_err = str(exc_sync)
                finally:
                    set_active_operation(state_dir, state="idle")
                if not cloud_sync_ok:
                    safe_err = redact_cloud_secrets(cloud_sync_err)[:200]
                    print(
                        f"[WARN ] [mc-agent] Pause timeout expired & providers stopped, "
                        f"but Cloud sync FAILED ({safe_err}). Run 'mcserver sync-push' before shutting down PC.",
                        flush=True,
                    )
                    try:
                        with cluster_mutex(timeout_seconds=2.0):
                            own_err = load_ownership(cfg)
                            own_err["pending_cloud_sync"] = True
                            own_err["last_cloud_sync_error"] = safe_err
                            own_err["last_cloud_sync_error_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
                            append_history(own_err, "pause_expired_cloud_sync_failed", safe_err)
                            save_ownership(own_err)
                    except Exception:
                        pass
            if not expired_cloud_push or cloud_sync_ok:
                print("[mc-agent] Pause timeout expired; active providers stopped.", flush=True)
            return "pause_expired"
        except TimeoutError:
            return "busy"
        except Exception as e:
            return f"error:{e}"
        finally:
            _local_op_lock.release()

    def step(self) -> str:
        from utils.cloud_sync import cloud_configured, fetch_cloud_state, mark_cloud_stopped, push_server_to_cloud

        pause_res = self._expire_paused_session_if_due()
        if pause_res:
            return pause_res

        cfg = load_cluster_config()
        if not cfg.get("enabled") or not cfg.get("auto_sync_offline_changes", True):
            return "skipped"
        if not cloud_configured(cfg) or self.mc_server.is_running():
            return "skipped"
        state_dir = get_cluster_state_dir()
        if str(get_active_operation(state_dir).get("state") or "idle") != "idle":
            return "busy"
        srv_dir = Path(cfg["server_dir"]).expanduser()
        if not srv_dir.is_dir():
            return "skipped"

        own = load_ownership(cfg)
        my_id = str(cfg.get("node_id") or "")
        if own.get("owner_id") != my_id or own.get("mc_state") != "stopped" or own.get("transfer_state") != "idle":
            return "skipped"

        synced_sha = str(own.get("last_manifest_sha256") or "")
        force_cloud_sync = bool(own.get("pending_cloud_sync") or str(own.get("last_cloud_sync_error") or "").strip())
        cache_path = manifest_stat_cache_path(cfg)
        cache_data = self._get_cached_manifest(cache_path)

        if cache_data is None:
            if not synced_sha and not force_cloud_sync:
                return "skipped"
            if not _local_op_lock.acquire(blocking=False):
                return "busy"
            try:
                manifest = build_manifest(srv_dir)
                save_manifest_cache(cache_path, manifest)
                cache_data = manifest
                if manifest["manifest_sha256"] == synced_sha and not force_cloud_sync:
                    self._last_dirty_fp = ""
                    self._settled_ticks = 0
                    return "cache_initialized"
            finally:
                _local_op_lock.release()

        has_changes = has_local_stat_changes(srv_dir, cache_data, expected_manifest_sha=synced_sha)
        if not has_changes and not force_cloud_sync:
            self._last_dirty_fp = ""
            self._settled_ticks = 0
            return "clean"

        if has_changes:
            fp = compute_local_stat_fingerprint(srv_dir)
            if not fp:
                return "skipped"
            if fp != self._last_dirty_fp:
                self._last_dirty_fp = fp
                self._settled_ticks = 0
                return "settling"
            self._settled_ticks += 1

        if not _local_op_lock.acquire(blocking=False):
            return "busy"
        try:
            state_dir = get_cluster_state_dir()
            if str(get_active_operation(state_dir).get("state") or "idle") != "idle":
                return "busy"
            with cluster_mutex(timeout_seconds=2.0):
                cfg = load_cluster_config()
                own = load_ownership(cfg)
                if self.mc_server.is_running() or own.get("owner_id") != cfg["node_id"] or own.get("mc_state") != "stopped" or own.get("transfer_state") != "idle":
                    return "skipped"
                rt = inspect_minecraft_runtime(
                    cfg["server_dir"],
                    server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
                    tmux_session=cfg.get("tmux_session", "mc-cardboard"),
                    mc_port=int(cfg.get("mc_port", 25565)),
                    vc_port=int(cfg.get("voicechat_port", 24454)),
                )
                if rt["running"]:
                    return "skipped"

            ok_cs, _, cstate = fetch_cloud_state(cfg)
            if not ok_cs:
                return "error:cloud_unreachable"
            c_owner = str(cstate.get("owner_id") or "")
            if c_owner != cfg["node_id"]:
                if c_owner and force_cloud_sync:
                    with cluster_mutex(timeout_seconds=5.0):
                        own_clr = load_ownership(cfg)
                        own_clr.pop("pending_cloud_sync", None)
                        own_clr.pop("last_cloud_sync_error", None)
                        own_clr.pop("last_cloud_sync_error_at", None)
                        save_ownership(own_clr)
                return "skipped"
            if str(cstate.get("mc_state") or "stopped") != "stopped":
                ok_ms, msg_ms, cs_stopped = mark_cloud_stopped(cfg)
                if not ok_ms:
                    return f"error:{msg_ms}"
                if isinstance(cs_stopped, dict) and cs_stopped:
                    cstate = cs_stopped

            # Double-check if current content hash actually differs from DO manifest (and Cloud is synced)
            cached_now = load_manifest_cache(cache_path)
            manifest_check = build_manifest(srv_dir, cached_manifest=cached_now)
            save_manifest_cache(cache_path, manifest_check)
            if str(cstate.get("sync_state") or "") == "synced" and manifest_check["manifest_sha256"] == str(cstate.get("manifest_sha256") or ""):
                with cluster_mutex(timeout_seconds=5.0):
                    own_c = load_ownership(cfg)
                    own_c["last_manifest_sha256"] = manifest_check["manifest_sha256"]
                    own_c.pop("pending_cloud_sync", None)
                    own_c.pop("last_cloud_sync_error", None)
                    own_c.pop("last_cloud_sync_error_at", None)
                    save_ownership(own_c)
                self._last_dirty_fp = ""
                self._settled_ticks = 0
                return "clean"

            set_active_operation(
                state_dir,
                state="pushing_cloud",
                detail="Auto-syncing offline changes to Cloud",
                owner_pid=os.getpid(),
            )
            try:
                watch_kw: dict[str, Any] = {
                    "backup_file": str(own.get("last_backup_file") or ""),
                    "progress_cb": lambda _p, _m: set_active_operation(
                        state_dir,
                        state="pushing_cloud",
                        detail="Auto-syncing offline changes to Cloud",
                        owner_pid=os.getpid(),
                    ),
                }
                if cstate.get("epoch") is not None:
                    watch_kw["expected_epoch"] = int(cstate["epoch"])
                ok_p, msg_p, cstate2 = push_server_to_cloud(cfg, **watch_kw)
            finally:
                set_active_operation(state_dir, state="idle")
            if not ok_p:
                return f"error:{msg_p}"
            with cluster_mutex(timeout_seconds=10.0):
                own2 = load_ownership(cfg)
                own2["epoch"] = int(cstate2.get("epoch") or own2.get("epoch") or 1)
                own2["last_manifest_sha256"] = str(cstate2.get("manifest_sha256") or manifest_check["manifest_sha256"])
                own2.pop("pending_cloud_sync", None)
                own2.pop("last_cloud_sync_error", None)
                own2.pop("last_cloud_sync_error_at", None)
                save_ownership(own2)
            self._last_dirty_fp = ""
            self._settled_ticks = 0
            print(
                f"[mc-agent] Auto-synced offline changes to Cloud (epoch {own2['epoch']})",
                flush=True,
            )
            return "synced"
        except TimeoutError:
            return "busy"
        except Exception as e:
            return f"error:{e}"
        finally:
            _local_op_lock.release()


def handle_cluster_get(handler, path: str, mc_server, wake_proxy=None, idle_watcher=None) -> bool:
    if path == "/v1/cluster/ping":
        payload: dict[str, Any] = {"ok": True, "service": "mc-host-agent", "os": platform.system().lower()}
        if (
            _is_loopback(handler.client_address)
            and handler.headers.get("Origin") is None
            and _is_loopback_host_header(handler)
        ):
            cfg = load_cluster_config()
            payload["cluster_id"] = cfg.get("cluster_id")
            payload["state_dir"] = str(get_cluster_state_dir().resolve())
        _send_json(handler, payload)
        return True

    if path == "/v1/cluster/status":
        ok, cfg = _verify_cluster_auth(handler, "GET", path, b"")
        if not ok:
            return True
        own = load_ownership(cfg)
        rt = inspect_minecraft_runtime(
            cfg["server_dir"],
            server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
            tmux_session=cfg.get("tmux_session", "mc-cardboard"),
            mc_port=int(cfg.get("mc_port", 25565)),
            vc_port=int(cfg.get("voicechat_port", 24454)),
        )
        _send_json(handler, {
            "ok": True,
            "node_id": cfg["node_id"],
            "node_name": cfg["node_name"],
            "os": cfg["os"],
            "cluster_owner": str(cfg.get("cluster_owner") or "").strip(),
            "admins": [str(x).strip() for x in (cfg.get("admins") or []) if str(x).strip()],
            "member_permissions": cfg.get("member_permissions") if isinstance(cfg.get("member_permissions"), dict) else {},
            "ownership": own,
            "runtime": rt,
            "active_operation": get_active_operation(get_cluster_state_dir()),
            "local_offline_changes": peer_has_unsynced_local_changes(cfg, own, rt),
        })
        return True

    if path.startswith("/v1/local/"):
        if not _require_local_auth(handler):
            return True
        cfg = load_cluster_config()
        if path == "/v1/local/status":
            own = load_ownership(cfg)
            rt = inspect_minecraft_runtime(
                cfg["server_dir"],
                server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
                tmux_session=cfg.get("tmux_session", "mc-cardboard"),
                mc_port=int(cfg.get("mc_port", 25565)),
                vc_port=int(cfg.get("voicechat_port", 24454)),
            )
            prov = win_providers.status_snapshot(cfg)
            _secret_cfg_keys = {
                "cluster_secret",
                "cloud_blob_sas_url",
                "cloud_s3_access_key",
                "cloud_s3_secret_key",
                "duckdns_token",
            }
            _send_json(handler, {
                "ok": True,
                "config": {k: v for k, v in cfg.items() if k not in _secret_cfg_keys},
                "ownership": own,
                "runtime": rt,
                "active_operation": get_active_operation(get_cluster_state_dir()),
                "providers": prov,
                "managed_running": mc_server.is_running(),
                "managed_ready": mc_server.is_ready(),
                "uptime_s": mc_server.get_uptime_seconds(),
                "wake_proxy": wake_proxy.status() if wake_proxy is not None else None,
                "idle_watcher": idle_watcher.status() if idle_watcher is not None else None,
            })
            return True

        if path == "/v1/local/idle/status":
            if idle_watcher is not None:
                _send_json(handler, {"ok": True, **idle_watcher.status()})
            else:
                _send_json(handler, {
                    "ok": True,
                    "enabled": bool(cfg.get("idle_shutdown_enabled", True)),
                    "minutes": int(cfg.get("idle_shutdown_minutes") or 5),
                    "empty_seconds": 0,
                    "remaining_seconds": int(cfg.get("idle_shutdown_minutes") or 5) * 60 if cfg.get("idle_shutdown_enabled", True) else None,
                })
            return True

        if path == "/v1/local/wake/status":
            if wake_proxy is not None:
                _send_json(handler, {"ok": True, **wake_proxy.status()})
            else:
                from utils.wake_proxy import get_wake_start_log_path, normalize_wake_providers
                _send_json(handler, {
                    "ok": True,
                    "enabled": bool(cfg.get("wake_on_join", False)),
                    "mode": str(cfg.get("wake_mode") or "local"),
                    "providers": normalize_wake_providers(cfg.get("wake_providers")),
                    "cooldown_seconds": int(cfg.get("wake_cooldown_seconds") or 90),
                    "listening": False,
                    "suspended": False,
                    "log_path": str(get_wake_start_log_path()),
                })
            return True

        if path.startswith("/v1/local/console/logs"):
            c_mode = str(cfg.get("console_mode") or "").strip().lower()
            if c_mode == "disabled" or not (is_console_allowed(cfg) or c_mode == "restricted"):
                _send_json(handler, {"ok": False, "msg": "Console access is disabled on this host."}, code=403)
                return True
            from urllib.parse import parse_qs, urlparse
            qs = parse_qs(urlparse(path).query)
            raw_n = (qs.get("n") or ["120"])[0]
            try:
                n_val = int(raw_n)
            except (TypeError, ValueError):
                n_val = 120
            n = min(500, max(10, n_val))
            _send_json(handler, {
                "ok": True,
                "running": mc_server.is_running(),
                "ready": mc_server.is_ready(),
                "logs": mc_server.get_logs(n),
            })
            return True

    return False


def _registered_sender_pubkey(cur_cfg: dict[str, Any], sender_id: str) -> str:
    sid = str(sender_id or "").strip()
    if not sid:
        return ""
    if sid == str(cur_cfg.get("node_id") or "").strip():
        return str(cur_cfg.get("public_key") or "").strip()
    pinfo = (cur_cfg.get("peers") or {}).get(sid)
    return str(pinfo.get("public_key") or "").strip() if isinstance(pinfo, dict) else ""


def _verify_sender_identity_ed25519(
    handler,
    method: str,
    path: str,
    body_bytes: bytes,
    cur_cfg: dict[str, Any],
    sender_id: str,
    *,
    require_pinned: bool = False,
) -> tuple[bool, str]:
    """Enforce registered Ed25519 member signature (prevents sender spoofing with shared secret)."""
    reg_pk = _registered_sender_pubkey(cur_cfg, sender_id)
    if not reg_pk:
        if require_pinned:
            return False, f"Pinned Ed25519 identity required for '{sender_id}' on this privileged action"
        return True, "OK"
    return verify_cluster_ed25519(method, path, handler.headers, body_bytes, reg_pk)


def _verify_handover_caller(handler, path: str, body_bytes: bytes, body: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    """Enforce Ed25519 sender identity and `can_host` permission on P2P handover routes."""
    sender = str(handler.headers.get("X-MC-Cluster-Sender") or "").strip()
    claim_id = str(body.get("requester_id") or body.get("new_owner_id") or "").strip()
    if sender and claim_id and sender != claim_id:
        _send_json(handler, {"ok": False, "msg": "Sender identity mismatch on handover"}, code=403)
        return False, {}
    cur_cfg = load_cluster_config()
    actor_id = sender or claim_id
    cur_admins = [str(x).strip() for x in (cur_cfg.get("admins") or []) if str(x).strip()]
    cur_owner = str(cur_cfg.get("cluster_owner") or "").strip() or (cur_admins[0] if cur_admins else "")
    require_pinned = bool(cur_cfg.get("enabled") and (cur_owner or cur_admins))
    if require_pinned and not actor_id:
        _send_json(handler, {"ok": False, "msg": "Authenticated member identity required on handover"}, code=403)
        return False, {}
    if actor_id:
        ok_ed, msg_ed = _verify_sender_identity_ed25519(
            handler,
            "POST",
            path,
            body_bytes,
            cur_cfg,
            actor_id,
            require_pinned=require_pinned,
        )
        if not ok_ed:
            _send_json(handler, {"ok": False, "msg": msg_ed}, code=403)
            return False, {}
        if cur_cfg.get("enabled") and not has_cluster_perm(cur_cfg, "can_host", actor_id):
            _send_json(handler, {"ok": False, "msg": f"Hosting permission ('can_host') is disabled for '{actor_id}'"}, code=403)
            return False, {}
    return True, cur_cfg


def handle_cluster_post(handler, path: str, mc_server, wake_proxy=None, idle_watcher=None) -> bool:
    if path.startswith("/v1/cluster/"):
        try:
            body_bytes = _read_raw_body(handler)
        except PayloadTooLargeError as exc:
            _send_json(handler, {"ok": False, "msg": str(exc)}, code=413)
            return True
        except InvalidContentLengthError as exc:
            _send_json(handler, {"ok": False, "msg": str(exc)}, code=400)
            return True
        ok, cfg = _verify_cluster_auth(handler, "POST", path, body_bytes)
        if not ok:
            return True
        try:
            body = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
        except Exception:
            _send_json(handler, {"ok": False, "msg": "Invalid JSON body"}, code=400)
            return True
        if not isinstance(body, dict):
            _send_json(handler, {"ok": False, "msg": "JSON body must be an object"}, code=400)
            return True

        if path == "/v1/cluster/handover/prepare":
            ok_ho, _ = _verify_handover_caller(handler, path, body_bytes, body)
            if not ok_ho:
                return True
            code, resp = handle_handover_prepare(cfg, body, mc_controller=mc_server)
            if code == 200:
                win_providers.stop_all()
            _send_json(handler, resp, code=code)
            return True

        if path == "/v1/cluster/handover/commit":
            ok_ho, _ = _verify_handover_caller(handler, path, body_bytes, body)
            if not ok_ho:
                return True
            code, resp = handle_handover_commit(cfg, body)
            _send_json(handler, resp, code=code)
            return True

        if path == "/v1/cluster/handover/abort":
            ok_ho, _ = _verify_handover_caller(handler, path, body_bytes, body)
            if not ok_ho:
                return True
            sender_abort = str(handler.headers.get("X-MC-Cluster-Sender") or "").strip()
            code, resp = handle_handover_abort(cfg, body, sender_id=sender_abort)
            _send_json(handler, resp, code=code)
            return True

        if path == "/v1/cluster/handover/transfer-grant":
            ok_ho, _ = _verify_handover_caller(handler, path, body_bytes, body)
            if not ok_ho:
                return True
            code, resp = handle_handover_transfer_grant(cfg, body)
            _send_json(handler, resp, code=code)
            return True

        if path == "/v1/cluster/rotate-secret":
            sender = str(handler.headers.get("X-MC-Cluster-Sender") or "").strip()
            new_secret = str(body.get("new_secret") or "").strip()
            revoked_id = str(body.get("revoked_node_id") or "").strip()
            if len(new_secret) < 32:
                _send_json(handler, {"ok": False, "msg": "Invalid new_secret"}, code=400)
                return True
            if revoked_id == cfg["node_id"]:
                _send_json(handler, {"ok": False, "msg": "Cannot apply self-revocation"}, code=403)
                return True
            with cluster_mutex(timeout_seconds=10.0):
                cur_cfg = load_cluster_config()
                cur_admins = [str(x).strip() for x in (cur_cfg.get("admins") or []) if str(x).strip()]
                cur_owner = str(cur_cfg.get("cluster_owner") or "").strip() or (cur_admins[0] if cur_admins else "")
                ok_ed, msg_ed = _verify_sender_identity_ed25519(handler, "POST", path, body_bytes, cur_cfg, sender, require_pinned=bool(cur_owner or cur_admins))
                if not ok_ed:
                    _send_json(handler, {"ok": False, "msg": msg_ed}, code=403)
                    return True
                if (cur_owner or cur_admins) and sender != cur_owner and sender not in cur_admins:
                    _send_json(handler, {"ok": False, "msg": "Only a cluster admin can rotate cluster_secret"}, code=403)
                    return True
                if revoked_id and cur_owner and revoked_id == cur_owner:
                    _send_json(handler, {"ok": False, "msg": "Cannot kick/revoke the Cluster Owner"}, code=403)
                    return True
                if revoked_id and revoked_id in cur_admins and cur_owner and sender != cur_owner:
                    _send_json(handler, {"ok": False, "msg": "Only the Cluster Owner can revoke another admin"}, code=403)
                    return True
                if len(new_secret) > 256:
                    _send_json(handler, {"ok": False, "msg": "new_secret exceeds maximum length"}, code=400)
                    return True
                cur_cfg["cluster_secret"] = new_secret
                if revoked_id:
                    peers = dict(cur_cfg.get("peers") or {})
                    peers.pop(revoked_id, None)
                    cur_cfg["peers"] = peers
                    if cur_admins:
                        rem_admins = [a for a in cur_admins if a != revoked_id]
                        if rem_admins:
                            cur_cfg["admins"] = rem_admins
                    cur_perms = cur_cfg.get("member_permissions") if isinstance(cur_cfg.get("member_permissions"), dict) else {}
                    if revoked_id in cur_perms:
                        cur_perms.pop(revoked_id, None)
                        cur_cfg["member_permissions"] = cur_perms
                    rev = list(cur_cfg.get("revoked_peers") or [])
                    if revoked_id not in rev:
                        rev.append(revoked_id)
                    cur_cfg["revoked_peers"] = rev[-256:]
                    pend = list(cur_cfg.get("pending_revocations") or [])
                    if revoked_id not in pend:
                        pend.append(revoked_id)
                    cur_cfg["pending_revocations"] = pend[-256:]
                save_cluster_config(cur_cfg)
            _send_json(handler, {"ok": True, "node_id": cfg["node_id"]})
            return True

        if path == "/v1/cluster/admins-sync":
            sender = str(handler.headers.get("X-MC-Cluster-Sender") or "").strip()
            raw_admins = body.get("admins")
            if not isinstance(raw_admins, list):
                _send_json(handler, {"ok": False, "msg": "admins must be a list"}, code=400)
                return True
            clean_admins: list[str] = []
            for item in raw_admins:
                nid = str(item or "").strip()
                if nid and nid not in clean_admins:
                    clean_admins.append(nid)
            if not clean_admins or any(nid in {"__proto__", "constructor", "prototype", "toString", "valueOf", "hasOwnProperty"} for nid in clean_admins):
                _send_json(handler, {"ok": False, "msg": "admins must be a non-empty list of valid member IDs"}, code=400)
                return True
            req_owner = str(body.get("cluster_owner") or "").strip()
            with cluster_mutex(timeout_seconds=10.0):
                cur_cfg = load_cluster_config()
                cur_admins = [str(x).strip() for x in (cur_cfg.get("admins") or []) if str(x).strip()]
                cur_owner = str(cur_cfg.get("cluster_owner") or "").strip() or (cur_admins[0] if cur_admins else "")
                ok_ed, msg_ed = _verify_sender_identity_ed25519(handler, "POST", path, body_bytes, cur_cfg, sender, require_pinned=bool(cur_owner or cur_admins))
                if not ok_ed:
                    _send_json(handler, {"ok": False, "msg": msg_ed}, code=403)
                    return True
                if cur_owner and sender != cur_owner:
                    _send_json(handler, {"ok": False, "msg": "Only the Cluster Owner can update admin roles"}, code=403)
                    return True
                if not cur_owner and cur_admins and sender not in cur_admins:
                    _send_json(handler, {"ok": False, "msg": "Only a cluster admin can update admin roles"}, code=403)
                    return True
                revoked_as = {str(x).strip() for x in (cur_cfg.get("revoked_peers") or []) if str(x).strip()}
                clean_admins = [a for a in clean_admins if a not in revoked_as]
                if not clean_admins:
                    _send_json(handler, {"ok": False, "msg": "admins cannot consist only of revoked members"}, code=400)
                    return True
                if cur_owner and cur_owner not in clean_admins:
                    clean_admins.insert(0, cur_owner)
                if not cur_owner and req_owner:
                    cur_cfg["cluster_owner"] = req_owner
                signed_pol = body.get("signed_policy")
                if signed_pol is not None:
                    owner_check = cur_owner or req_owner
                    owner_pk = (
                        str(cur_cfg.get("public_key") or "").strip()
                        if owner_check == str(cur_cfg.get("node_id") or "").strip()
                        else str(((cur_cfg.get("peers") or {}).get(owner_check) or {}).get("public_key") or "").strip()
                    )
                    min_rev = max(
                        int(cur_cfg.get("last_policy_revision") or 0),
                        int(((cur_cfg.get("signed_policy") or {}) if isinstance(cur_cfg.get("signed_policy"), dict) else {}).get("policy_revision") or 0),
                    )
                    ok_pol, msg_pol = verify_permission_policy(
                        signed_pol,
                        expected_cluster_id=str(cur_cfg.get("cluster_id") or "").strip(),
                        expected_owner_id=owner_check,
                        expected_owner_pubkey=owner_pk,
                        min_revision=min_rev,
                    )
                    if not ok_pol:
                        _send_json(handler, {"ok": False, "msg": msg_pol}, code=403)
                        return True
                    pol_admins = [str(x).strip() for x in (signed_pol.get("admins") or []) if str(x).strip()]
                    if cur_owner and cur_owner not in pol_admins:
                        pol_admins.insert(0, cur_owner)
                    cur_cfg["signed_policy"] = dict(signed_pol)
                    cur_cfg["admins"] = pol_admins or clean_admins
                    if isinstance(signed_pol.get("member_permissions"), dict):
                        from utils.cluster_state import normalize_member_permissions
                        cur_cfg["member_permissions"] = normalize_member_permissions(signed_pol["member_permissions"])
                    if "console_mode" in signed_pol:
                        cur_cfg["console_mode"] = str(signed_pol.get("console_mode") or "").strip().lower()
                    if isinstance(signed_pol.get("console_allowlist"), list):
                        cur_cfg["console_allowlist"] = sorted({str(x).strip().lower() for x in signed_pol["console_allowlist"] if str(x).strip()})
                    clean_admins = list(cur_cfg["admins"])
                else:
                    cur_cfg["admins"] = clean_admins
                save_cluster_config(cur_cfg)
            _send_json(handler, {"ok": True, "admins": clean_admins})
            return True

        if path == "/v1/cluster/owner-transfer":
            sender = str(handler.headers.get("X-MC-Cluster-Sender") or "").strip()
            new_owner = str(body.get("new_owner") or "").strip()
            if not new_owner or new_owner in {"__proto__", "constructor", "prototype", "toString", "valueOf", "hasOwnProperty"}:
                _send_json(handler, {"ok": False, "msg": "Valid new_owner required"}, code=400)
                return True
            with cluster_mutex(timeout_seconds=10.0):
                cur_cfg = load_cluster_config()
                cur_admins = [str(x).strip() for x in (cur_cfg.get("admins") or []) if str(x).strip()]
                cur_owner = str(cur_cfg.get("cluster_owner") or "").strip() or (cur_admins[0] if cur_admins else "")
                ok_ed, msg_ed = _verify_sender_identity_ed25519(handler, "POST", path, body_bytes, cur_cfg, sender, require_pinned=bool(cur_owner or cur_admins))
                if not ok_ed:
                    _send_json(handler, {"ok": False, "msg": msg_ed}, code=403)
                    return True
                if cur_owner and sender != cur_owner:
                    _send_json(handler, {"ok": False, "msg": "Only the Cluster Owner can transfer ownership"}, code=403)
                    return True
                known_members = set(cur_admins) | {str(k).strip() for k in (cur_cfg.get("peers") or {}).keys()}
                my_nid = str(cur_cfg.get("node_id") or "").strip()
                if my_nid:
                    known_members.add(my_nid)
                if cur_owner:
                    known_members.add(cur_owner)
                if known_members and new_owner not in known_members:
                    _send_json(handler, {"ok": False, "msg": f"Cannot transfer ownership to unknown member '{new_owner}'"}, code=400)
                    return True
                revoked_ot = {str(x).strip() for x in (cur_cfg.get("revoked_peers") or []) if str(x).strip()}
                if new_owner in revoked_ot:
                    _send_json(handler, {"ok": False, "msg": f"Cannot transfer ownership to revoked peer '{new_owner}'"}, code=400)
                    return True
                if (cur_owner or cur_admins) and not _registered_sender_pubkey(cur_cfg, new_owner):
                    _send_json(
                        handler,
                        {"ok": False, "msg": f"Cannot transfer ownership to '{new_owner}': peer has no pinned Ed25519 public key."},
                        code=400,
                    )
                    return True
                cur_cfg["cluster_owner"] = new_owner
                if new_owner not in cur_admins:
                    cur_admins.append(new_owner)
                if cur_owner and cur_owner not in cur_admins:
                    cur_admins.insert(0, cur_owner)
                cur_cfg["admins"] = cur_admins
                cur_perms = cur_cfg.get("member_permissions") if isinstance(cur_cfg.get("member_permissions"), dict) else {}
                if new_owner in cur_perms:
                    cur_perms.pop(new_owner, None)
                    cur_cfg["member_permissions"] = cur_perms
                cur_cfg["signed_policy"] = {}
                save_cluster_config(cur_cfg)
            _send_json(handler, {"ok": True, "cluster_owner": new_owner, "admins": cur_admins})
            return True

        if path == "/v1/cluster/perms-sync":
            sender = str(handler.headers.get("X-MC-Cluster-Sender") or "").strip()
            target_id = str(body.get("target_id") or "").strip()
            raw_perms = body.get("permissions")
            _reserved_ids = {"__proto__", "constructor", "prototype", "tostring", "valueof", "hasownproperty"}
            if not target_id or target_id.lower() in _reserved_ids or not isinstance(raw_perms, dict):
                _send_json(handler, {"ok": False, "msg": "Valid target_id and permissions object required"}, code=400)
                return True
            with cluster_mutex(timeout_seconds=10.0):
                cur_cfg = load_cluster_config()
                cur_admins = [str(x).strip() for x in (cur_cfg.get("admins") or []) if str(x).strip()]
                cur_owner = str(cur_cfg.get("cluster_owner") or "").strip() or (cur_admins[0] if cur_admins else "")
                ok_ed, msg_ed = _verify_sender_identity_ed25519(handler, "POST", path, body_bytes, cur_cfg, sender, require_pinned=bool(cur_owner or cur_admins))
                if not ok_ed:
                    _send_json(handler, {"ok": False, "msg": msg_ed}, code=403)
                    return True
                revoked_ps = {str(x).strip() for x in (cur_cfg.get("revoked_peers") or []) if str(x).strip()}
                if target_id in revoked_ps:
                    _send_json(handler, {"ok": False, "msg": "Cannot modify permissions of a revoked peer"}, code=403)
                    return True
                if (cur_owner or cur_admins) and sender != cur_owner and sender not in cur_admins:
                    _send_json(handler, {"ok": False, "msg": "Only a cluster admin can update member permissions"}, code=403)
                    return True
                if cur_owner and target_id == cur_owner:
                    _send_json(handler, {"ok": False, "msg": "Cannot modify permissions of the Cluster Owner"}, code=403)
                    return True
                if target_id in cur_admins and cur_owner and sender != cur_owner:
                    _send_json(handler, {"ok": False, "msg": "Only the Cluster Owner can manage admin permissions"}, code=403)
                    return True
                from utils.cluster_state import DEFAULT_MEMBER_PERMS, normalize_member_permissions
                cur_all = normalize_member_permissions(cur_cfg.get("member_permissions"))
                if target_id not in cur_all and len(cur_all) >= 128:
                    _send_json(handler, {"ok": False, "msg": "member_permissions limit reached"}, code=400)
                    return True
                cur_all[target_id] = {str(k): bool(v) for k, v in raw_perms.items() if str(k) in DEFAULT_MEMBER_PERMS}
                cur_cfg["member_permissions"] = cur_all
                old_sp = cur_cfg.get("signed_policy")
                if isinstance(old_sp, dict) and old_sp.get("policy_revision"):
                    cur_cfg["last_policy_revision"] = max(int(cur_cfg.get("last_policy_revision") or 0), int(old_sp.get("policy_revision") or 0))
                cur_cfg["signed_policy"] = {}
                save_cluster_config(cur_cfg)
            _send_json(handler, {"ok": True, "target_id": target_id})
            return True

        if path == "/v1/cluster/peer-join":
            sender = str(handler.headers.get("X-MC-Cluster-Sender") or "").strip()
            joining_id = str(body.get("node_id") or sender).strip()
            if joining_id != sender:
                _send_json(handler, {"ok": False, "msg": "Sender identity mismatch on peer-join"}, code=403)
                return True
            joining_name = str(body.get("name") or joining_id).strip()
            raw_eps = body.get("endpoints")
            if raw_eps is None:
                eps_list: list[str] = []
            elif isinstance(raw_eps, list):
                eps_list = [str(x).strip() for x in raw_eps if str(x).strip()]
            else:
                _send_json(handler, {"ok": False, "msg": "endpoints must be a list"}, code=400)
                return True
            try:
                joining_port = int(body.get("port") or 7842)
            except (TypeError, ValueError):
                _send_json(handler, {"ok": False, "msg": "Invalid port"}, code=400)
                return True
            if not (1 <= joining_port <= 65535):
                _send_json(handler, {"ok": False, "msg": "Out-of-range port"}, code=400)
                return True
            _reserved_pj = {"__proto__", "constructor", "prototype", "tostring", "valueof", "hasownproperty"}
            if not joining_id or joining_id.lower() in _reserved_pj or joining_id == cfg["node_id"]:
                _send_json(handler, {"ok": False, "msg": "Invalid joining node_id"}, code=400)
                return True
            if not eps_list:
                _send_json(handler, {"ok": False, "msg": "No endpoints provided"}, code=400)
                return True
            in_pk = str(body.get("public_key") or handler.headers.get(NODE_PUBKEY_HEADER) or "").strip()
            with cluster_mutex(timeout_seconds=10.0):
                cur_cfg = load_cluster_config()
                reg_pk = _registered_sender_pubkey(cur_cfg, joining_id)
                if reg_pk:
                    ok_ed, msg_ed = verify_cluster_ed25519("POST", path, handler.headers, body_bytes, reg_pk)
                    if not ok_ed:
                        _send_json(handler, {"ok": False, "msg": msg_ed}, code=403)
                        return True
                    if in_pk and in_pk != reg_pk:
                        _send_json(handler, {"ok": False, "msg": "Ed25519 public key mismatch for peer"}, code=403)
                        return True
                elif in_pk:
                    ok_ed, msg_ed = verify_cluster_ed25519("POST", path, handler.headers, body_bytes, in_pk)
                    if not ok_ed:
                        _send_json(handler, {"ok": False, "msg": msg_ed}, code=403)
                        return True
                cur_admins_pj = [str(x).strip() for x in (cur_cfg.get("admins") or []) if str(x).strip()]
                cur_owner_pj = str(cur_cfg.get("cluster_owner") or "").strip() or (cur_admins_pj[0] if cur_admins_pj else "")
                if not reg_pk and ((cur_owner_pj and joining_id == cur_owner_pj) or joining_id in cur_admins_pj):
                    _send_json(handler, {"ok": False, "msg": "Cannot register or update unpinned owner/admin via peer-join"}, code=403)
                    return True
                revoked = {str(x).strip() for x in (cur_cfg.get("revoked_peers") or []) if str(x).strip()}
                if joining_id in revoked:
                    _send_json(handler, {"ok": False, "msg": "Peer has been revoked"}, code=403)
                    return True
                peer_meta = {"name": joining_name, "endpoints": eps_list, "port": joining_port, "os": str(body.get("os") or "")}
                if in_pk:
                    peer_meta["public_key"] = in_pk
                merge_remote_peers(
                    cur_cfg,
                    {joining_id: peer_meta},
                    persist=True,
                    _locked=True,
                )
                cur_cfg = load_cluster_config()
            _send_json(handler, {"ok": True, "node_id": cfg["node_id"], "peers": cur_cfg.get("peers") or {}})
            return True

        if path == "/v1/cluster/peer-leave":
            sender = str(handler.headers.get("X-MC-Cluster-Sender") or "").strip()
            leaving_id = str(body.get("node_id") or sender).strip()
            if leaving_id != sender:
                _send_json(handler, {"ok": False, "msg": "Sender identity mismatch on peer-leave"}, code=403)
                return True
            if not leaving_id or leaving_id == cfg["node_id"]:
                _send_json(handler, {"ok": False, "msg": "Invalid leaving node_id"}, code=400)
                return True
            with cluster_mutex(timeout_seconds=10.0):
                cur_cfg = load_cluster_config()
                from utils.cluster_state import effective_cluster_owner, normalize_admins_list
                req_pinned = bool(effective_cluster_owner(cur_cfg) or normalize_admins_list(cur_cfg.get("admins")))
                ok_ed, msg_ed = _verify_sender_identity_ed25519(
                    handler, "POST", path, body_bytes, cur_cfg, leaving_id, require_pinned=req_pinned
                )
                if not ok_ed:
                    _send_json(handler, {"ok": False, "msg": msg_ed}, code=403)
                    return True
                owner_now_pl = effective_cluster_owner(cur_cfg)
                if owner_now_pl and leaving_id == owner_now_pl:
                    _send_json(handler, {"ok": False, "msg": f"Cannot leave as Cluster Owner ('{owner_now_pl}'); transfer ownership first"}, code=403)
                    return True
                peers = dict(cur_cfg.get("peers") or {})
                existed = leaving_id in peers
                peers.pop(leaving_id, None)
                cur_cfg["peers"] = peers
                cur_admins = [a for a in normalize_admins_list(cur_cfg.get("admins")) if a != leaving_id]
                cur_cfg["admins"] = cur_admins
                save_cluster_config(cur_cfg)
            _send_json(handler, {"ok": True, "removed": leaving_id, "existed": existed})
            return True

        if path == "/v1/cluster/sync/file":
            ok_hc, _ = _verify_handover_caller(handler, path, body_bytes, body)
            if not ok_hc:
                return True
            rel_posix = str(body.get("path") or "")
            try:
                rel_p = validate_rel_posix(rel_posix)
            except ValueError as e:
                _send_json(handler, {"ok": False, "msg": str(e)}, code=400)
                return True
            sender_sf = str(handler.headers.get("X-MC-Cluster-Sender") or "").strip()
            with cluster_mutex(timeout_seconds=10.0):
                own_sf = load_ownership(cfg)
                tstate_sf = str(own_sf.get("transfer_state") or "idle")
                pend_sf = str(own_sf.get("pending_new_owner") or "").strip()
                if tstate_sf not in ("preparing", "transferring") or (pend_sf and sender_sf and pend_sf != sender_sf):
                    _send_json(handler, {"ok": False, "msg": "No active handover authorization for sync/file"}, code=403)
                    return True

            rt = inspect_minecraft_runtime(
                cfg["server_dir"],
                server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
                tmux_session=cfg.get("tmux_session", "mc-cardboard"),
                mc_port=int(cfg.get("mc_port", 25565)),
            )
            if rt["running"]:
                _send_json(handler, {"ok": False, "msg": "Refusing file sync while Minecraft is running"}, code=409)
                return True

            root_raw = Path(cfg["server_dir"]).expanduser()
            root = root_raw.resolve()
            world_names = _world_dir_names(root_raw)
            cur = root_raw
            allowed_root = root
            parts = rel_p.parts
            unsafe = False
            for idx, part in enumerate(parts):
                cur = cur / part
                if idx < len(parts) - 1:
                    if cur.is_symlink():
                        if idx == 0 and part in world_names and cur.is_dir():
                            allowed_root = cur.resolve()
                        else:
                            unsafe = True
                            break
                else:
                    if cur.is_symlink() or not cur.is_file():
                        unsafe = True
                        break
            fp = cur.resolve() if not unsafe else None
            if unsafe or fp is None or (allowed_root not in fp.parents) or not fp.is_file():
                _send_json(handler, {"ok": False, "msg": f"File not found: {rel_posix}"}, code=404)
                return True

            size = fp.stat().st_size
            handler.send_response(200)
            handler.send_header("Content-Type", "application/octet-stream")
            handler.send_header("Content-Length", str(size))
            handler.end_headers()
            with open(fp, "rb") as fh:
                while True:
                    chunk = fh.read(1024 * 256)
                    if not chunk:
                        break
                    handler.wfile.write(chunk)
            return True

        return False

    if path.startswith("/v1/local/"):
        if not _require_local_auth(handler):
            return True
        try:
            body_bytes = _read_raw_body(handler)
        except PayloadTooLargeError as exc:
            _send_json(handler, {"ok": False, "msg": str(exc)}, code=413)
            return True
        except InvalidContentLengthError as exc:
            _send_json(handler, {"ok": False, "msg": str(exc)}, code=400)
            return True
        try:
            body = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
        except Exception:
            _send_json(handler, {"ok": False, "msg": "Invalid JSON body"}, code=400)
            return True
        if not isinstance(body, dict):
            _send_json(handler, {"ok": False, "msg": "JSON body must be an object"}, code=400)
            return True

        try:
            cfg = load_cluster_config()
        except CorruptStateError as exc:
            _send_json(handler, {"ok": False, "msg": str(exc)}, code=500)
            return True

        if path == "/v1/local/wake/suspend":
            if wake_proxy is not None:
                wake_proxy.suspend()
            _send_json(handler, {"ok": True, "wake_proxy": wake_proxy.status() if wake_proxy is not None else None})
            return True

        if path == "/v1/local/wake/sync":
            if wake_proxy is not None:
                st_w = wake_proxy.resume() if not bool((body or {}).get("keep_suspended")) else wake_proxy.sync()
                _send_json(handler, {"ok": True, **st_w})
            else:
                _send_json(handler, {"ok": True, "listening": False})
            return True

        if path == "/v1/local/start":
            with _local_op_lock:
                raw_provs = body.get("providers")
                if raw_provs is None:
                    providers = []
                elif isinstance(raw_provs, list):
                    providers = [str(x).strip() for x in raw_provs if str(x).strip()]
                else:
                    _send_json(handler, {"ok": False, "msg": "providers must be a list"}, code=400)
                    return True
                req_mode = str(body.get("mode") or ("crossplay" if providers else "local")).strip().lower()
                preserve_paused_on_fail = bool(body.get("preserve_paused_on_fail"))
                with cluster_mutex(timeout_seconds=15.0):
                    try:
                        own = load_ownership(cfg)
                    except CorruptStateError as exc:
                        _send_json(handler, {"ok": False, "msg": str(exc)}, code=500)
                        return True
                    if cfg.get("enabled") and own.get("owner_id") != cfg["node_id"]:
                        _send_json(handler, {"ok": False, "msg": f"Cannot start: owner is {own.get('owner_id')}"}, code=409)
                        return True
                    act_op = get_active_operation(get_cluster_state_dir())
                    act_state = str(act_op.get("state") or "idle").strip().lower()
                    if act_state in ("backup", "restore", "pushing_cloud", "pulling_cloud", "handover", "cloud_cleanup"):
                        op_detail = str(act_op.get("detail") or "").strip()
                        _send_json(
                            handler,
                            {"ok": False, "msg": f"Cannot start Minecraft while '{act_state}' is in progress ({op_detail or 'busy'})."},
                            code=409,
                        )
                        return True
                    if wake_proxy is not None:
                        wake_proxy.suspend()
                    rt = inspect_minecraft_runtime(
                        cfg["server_dir"],
                        server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
                        tmux_session=cfg.get("tmux_session", "mc-cardboard"),
                        mc_port=int(cfg.get("mc_port", 25565)),
                    )
                    if rt["running"] and mc_server.is_running():
                        prov_res = win_providers.apply_providers(cfg, providers)
                        _send_json(handler, {
                            "ok": True,
                            "already_running": True,
                            "pid": mc_server.get_pid(),
                            "providers": prov_res,
                        })
                        return True
                    if rt["running"] and not mc_server.is_running():
                        if wake_proxy is not None:
                            wake_proxy.resume()
                        _send_json(handler, {"ok": False, "msg": f"Port {cfg['mc_port']} or Java already running outside agent."}, code=409)
                        return True

                    server_dir = Path(cfg["server_dir"]).expanduser()
                    if not server_dir.is_dir():
                        if wake_proxy is not None:
                            wake_proxy.resume()
                        _send_json(handler, {"ok": False, "msg": f"Server directory missing: {server_dir}"}, code=400)
                        return True

                    sync_local_server_port_files(
                        server_dir,
                        int(cfg.get("mc_port") or 25565),
                        int(cfg.get("voicechat_port") or 0),
                    )
                    # Apply optional local voice_host override if configured in machine-local providers
                    java_args = f"-Xms{cfg.get('min_ram', '1536M')} -Xmx{cfg.get('max_ram', '3584M')} -XX:+UseG1GC"
                    ok_s, msg_s = mc_server.start(
                        server_dir,
                        cfg.get("server_jar", "fabric-server-launch.jar"),
                        java_args,
                        java_bin=str(cfg.get("java_bin") or ""),
                    )
                    if not ok_s:
                        if wake_proxy is not None:
                            wake_proxy.resume()
                        _send_json(handler, {"ok": False, "msg": msg_s}, code=500)
                        return True

                # Wait for server readiness outside cluster_mutex so cluster ops do not block
                startup_timeout = get_startup_timeout_seconds(cfg)
                deadline = time.monotonic() + startup_timeout
                ready = False
                while time.monotonic() < deadline:
                    if not mc_server.is_running():
                        if wake_proxy is not None:
                            wake_proxy.resume()
                        tail = "\n".join(mc_server.get_logs(15))
                        _send_json(handler, {"ok": False, "msg": f"Minecraft exited during startup.\n{tail}"}, code=500)
                        return True
                    rt_now = inspect_minecraft_runtime(
                        server_dir,
                        server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
                        tmux_session="",
                        mc_port=int(cfg.get("mc_port", 25565)),
                    )
                    if rt_now["tcp_port_open"] and (mc_server.is_ready() or mc_server.get_uptime_seconds() >= 10):
                        ready = True
                        break
                    time.sleep(1.0)

                if not ready:
                    try:
                        mc_server.stop(timeout_seconds=20.0, force_kill_on_timeout=True)
                    except Exception:
                        pass
                    if not preserve_paused_on_fail:
                        try:
                            win_providers.stop_all()
                        except Exception:
                            pass
                    if wake_proxy is not None:
                        wake_proxy.resume()
                    try:
                        wait_for_minecraft_stopped(
                            server_dir,
                            server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
                            tmux_session=cfg.get("tmux_session", "mc-cardboard"),
                            mc_port=int(cfg.get("mc_port", 25565)),
                            timeout_seconds=15.0,
                        )
                    except Exception:
                        pass
                    _send_json(handler, {"ok": False, "msg": "Minecraft startup timed out waiting for TCP port; process stopped."}, code=504)
                    return True

                with cluster_mutex(timeout_seconds=15.0):
                    own = load_ownership(cfg)
                    if cfg.get("enabled") and own.get("owner_id") != cfg["node_id"]:
                        try:
                            mc_server.stop(timeout_seconds=20.0, force_kill_on_timeout=True)
                        except Exception:
                            pass
                        if wake_proxy is not None:
                            wake_proxy.resume()
                        _send_json(handler, {"ok": False, "msg": f"Ownership changed to {own.get('owner_id')} during startup."}, code=409)
                        return True
                    prov_res = win_providers.apply_providers(cfg, providers)
                    own["mc_state"] = "running"
                    own["mc_pid"] = mc_server.get_pid()
                    own["active_providers"] = prov_res.get("active_providers", providers)
                    own["requested_providers"] = list(providers)
                    own["paused_mode"] = req_mode
                    own.pop("paused_providers", None)
                    own.pop("paused_force", None)
                    own.pop("paused_until_epoch", None)
                    own.pop("paused_at_utc", None)
                    own.pop("last_pause_expired_at", None)
                    own["joining_addresses"] = prov_res.get("addresses", {})
                    append_history(own, "server_started", f"providers={','.join(providers) or 'local'}")
                    save_ownership(own)
                    set_active_operation(get_cluster_state_dir(), state="idle")

                _send_json(handler, {
                    "ok": True,
                    "pid": mc_server.get_pid(),
                    "providers": prov_res,
                    "ownership": own,
                })
                if bool(body.get("from_wake")) and bool(cfg.get("wake_notify", True)):
                    from utils.wake_proxy import send_desktop_notification
                    mc_port_n = int(cfg.get("mc_port") or 25565)
                    threading.Thread(
                        target=send_desktop_notification,
                        args=("PassMyWorld", f"Server is ONLINE on localhost:{mc_port_n} — click Join!"),
                        name="pmw-wake-notify",
                        daemon=True,
                    ).start()
                return True

        if path == "/v1/local/operation":
            op_state = str(body.get("state") or "idle").strip().lower()
            op_detail = str(body.get("detail") or "").strip()
            try:
                op_ttl = float(body.get("ttl_s") if body.get("ttl_s") is not None else 25.0)
            except (TypeError, ValueError):
                _send_json(handler, {"ok": False, "msg": "Invalid ttl_s"}, code=400)
                return True
            op_pid = body.get("owner_pid")
            res_op = set_active_operation(
                get_cluster_state_dir(),
                state=op_state,
                detail=op_detail,
                ttl_s=op_ttl,
                owner_pid=op_pid,
            )
            _send_json(handler, {"ok": True, "active_operation": res_op})
            return True

        if path == "/v1/local/pause":
            force_pause = bool((body or {}).get("force"))
            timeout_s = None if force_pause else get_pause_timeout_seconds()
            with _local_op_lock, cluster_mutex(timeout_seconds=15.0):
                try:
                    own = load_ownership(cfg)
                except CorruptStateError as exc:
                    _send_json(handler, {"ok": False, "msg": str(exc)}, code=500)
                    return True
                rt = inspect_minecraft_runtime(
                    cfg["server_dir"],
                    server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
                    tmux_session=cfg.get("tmux_session", "mc-cardboard"),
                    mc_port=int(cfg.get("mc_port", 25565)),
                )
                if own.get("mc_state") == "paused" and not rt["running"] and not mc_server.is_running():
                    upgraded = False
                    if force_pause and not own.get("paused_force"):
                        own["paused_force"] = True
                        own["paused_until_epoch"] = None
                        append_history(own, "server_pause_forced", "disabled auto-cleanup timer")
                        save_ownership(own)
                        upgraded = True
                    set_active_operation(get_cluster_state_dir(), state="idle")
                    rem_s = (
                        None
                        if (own.get("paused_force") or own.get("paused_until_epoch") is None)
                        else max(0, int(float(own["paused_until_epoch"]) - time.time()))
                    )
                    _send_json(handler, {
                        "ok": True,
                        "already_paused": True,
                        "upgraded_to_force": upgraded,
                        "force": bool(own.get("paused_force")),
                        "timeout_seconds": None if own.get("paused_force") else timeout_s,
                        "remaining_seconds": rem_s,
                        "providers": win_providers.status_snapshot(cfg),
                        "ownership": own,
                    })
                    return True
                if not rt["running"] and not mc_server.is_running():
                    _send_json(handler, {"ok": False, "msg": "Minecraft server is not running."}, code=409)
                    return True
                if rt["running"] and not mc_server.is_running():
                    _send_json(
                        handler,
                        {"ok": False, "msg": f"Port {cfg['mc_port']} or Java is running outside agent control."},
                        code=409,
                    )
                    return True
                if not mc_server.stop(timeout_seconds=180.0, force_kill_on_timeout=False):
                    _send_json(handler, {"ok": False, "msg": "Minecraft did not exit within timeout"}, code=500)
                    return True
                stopped_ok, rt_after = wait_for_minecraft_stopped(
                    cfg["server_dir"],
                    server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
                    tmux_session=cfg.get("tmux_session", "mc-cardboard"),
                    mc_port=int(cfg.get("mc_port", 25565)),
                    timeout_seconds=180.0,
                )
                if not stopped_ok:
                    _send_json(handler, {"ok": False, "msg": f"Java/port still active: {rt_after}"}, code=500)
                    return True

                kept_providers = list(
                    own.get("requested_providers")
                    if own.get("requested_providers") is not None
                    else (own.get("active_providers") or win_providers.active_providers)
                )
                now_ts = time.time()
                own["mc_state"] = "paused"
                own["mc_pid"] = None
                own["paused_providers"] = kept_providers
                own["paused_mode"] = str(own.get("paused_mode") or ("crossplay" if kept_providers else "local"))
                own["paused_force"] = force_pause
                own["paused_until_epoch"] = None if force_pause else (now_ts + float(timeout_s))
                own["paused_at_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now_ts))
                own.pop("last_pause_expired_at", None)
                append_history(
                    own,
                    "server_paused",
                    f"providers={','.join(kept_providers) or 'local'} force={force_pause}",
                )
                save_ownership(own)
                set_active_operation(get_cluster_state_dir(), state="idle")
                _send_json(handler, {
                    "ok": True,
                    "already_paused": False,
                    "upgraded_to_force": False,
                    "force": force_pause,
                    "timeout_seconds": timeout_s,
                    "remaining_seconds": timeout_s,
                    "providers": win_providers.status_snapshot(cfg),
                    "ownership": own,
                })
                return True

        if path == "/v1/local/stop":
            with _local_op_lock, cluster_mutex(timeout_seconds=15.0):
                if mc_server.is_running():
                    if not mc_server.stop(timeout_seconds=180.0, force_kill_on_timeout=False):
                        _send_json(handler, {"ok": False, "msg": "Minecraft did not exit within timeout"}, code=500)
                        return True
                else:
                    rt_ext = inspect_minecraft_runtime(
                        cfg["server_dir"],
                        server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
                        tmux_session=cfg.get("tmux_session", "mc-cardboard"),
                        mc_port=int(cfg.get("mc_port", 25565)),
                    )
                    if rt_ext["running"]:
                        _send_json(handler, {"ok": False, "msg": f"Port {cfg['mc_port']} or Java is running outside agent control."}, code=409)
                        return True
                stopped_ok, rt_after = wait_for_minecraft_stopped(
                    cfg["server_dir"],
                    server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
                    tmux_session=cfg.get("tmux_session", "mc-cardboard"),
                    mc_port=int(cfg.get("mc_port", 25565)),
                    timeout_seconds=180.0,
                )
                if not stopped_ok:
                    _send_json(handler, {"ok": False, "msg": f"Java/port still active: {rt_after}"}, code=500)
                    return True
                prov_stop = win_providers.stop_all()

                own = load_ownership(cfg)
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
                append_history(own, "server_stopped", "graceful")
                save_ownership(own)
                set_active_operation(get_cluster_state_dir(), state="idle")
                if wake_proxy is not None:
                    wake_proxy.resume()

                _send_json(handler, {"ok": True, "providers": prov_stop, "ownership": own})
                return True

        if path == "/v1/local/providers":
            providers = list(body.get("providers") or [])
            with _local_op_lock, cluster_mutex(timeout_seconds=15.0):
                prov_res = win_providers.apply_providers(cfg, providers)
                own = load_ownership(cfg)
                own["active_providers"] = prov_res.get("active_providers", providers)
                own["joining_addresses"] = prov_res.get("addresses", {})
                save_ownership(own)
            _send_json(handler, {"ok": True, "providers": prov_res, "ownership": own})
            return True

        if path == "/v1/local/console/send":
            cmd = str(body.get("cmd") or "").strip()
            if not cmd or len(cmd) > 300 or any(c in cmd for c in ("\n", "\r", "\0")):
                _send_json(handler, {"ok": False, "msg": "Invalid command"}, code=400)
                return True
            ok_cmd, msg_cmd = is_console_command_allowed(cfg, cmd)
            my_id = str(cfg.get("node_id") or "-")
            safe_cmd = _sanitize_console_cmd_for_history(cmd)
            if not ok_cmd:
                code_cmd = 400 if "Invalid command" in msg_cmd else 403
                if code_cmd == 403:
                    _record_local_history(cfg, "console_command_blocked", f"by={my_id} cmd={safe_cmd}")
                _send_json(handler, {"ok": False, "msg": msg_cmd}, code=code_cmd)
                return True
            ok = mc_server.send_command(cmd)
            if ok:
                _record_local_history(cfg, "console_command_sent", f"by={my_id} cmd={safe_cmd}")
            _send_json(handler, {"ok": bool(ok), "msg": "Sent" if ok else "Server offline"})
            return True

        if path == "/v1/local/backup":
            with _local_op_lock:
                rt = inspect_minecraft_runtime(
                    cfg["server_dir"],
                    server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
                    tmux_session=cfg.get("tmux_session", "mc-cardboard"),
                    mc_port=int(cfg.get("mc_port", 25565)),
                )
                if rt["running"]:
                    _send_json(handler, {"ok": False, "msg": "Stop server before creating backup."}, code=409)
                    return True
                try:
                    b_mode = str((body or {}).get("mode") or "diff").strip().lower()
                    res = backup_manager.create_smart_backup(
                        cfg["server_dir"],
                        cfg["backups_dir"],
                        mode=b_mode,
                        keep=int(cfg.get("backup_retention", 10)),
                        cluster_id=str(cfg.get("cluster_id") or ""),
                    )
                    arc_p = res.get("archive")
                    b_kind = str(res.get("kind") or "")
                    if b_kind != "unchanged" and arc_p:
                        _record_local_history(
                            cfg,
                            "backup_created",
                            f"by={cfg.get('node_id') or '-'} kind={b_kind} name={arc_p.name}",
                        )
                    _send_json(handler, {
                        "ok": True,
                        "kind": b_kind,
                        "archive": str(arc_p) if arc_p else "",
                        "name": arc_p.name if arc_p else "",
                        "msg": res.get("msg") or "",
                    })
                except Exception as e:
                    _send_json(handler, {"ok": False, "msg": str(e)}, code=500)
            return True

    return False
