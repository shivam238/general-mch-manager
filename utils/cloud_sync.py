from __future__ import annotations

import base64
import concurrent.futures
import datetime
import email.utils
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote, urlparse, urlunparse

try:
    import requests
except ImportError:
    requests = None

from utils.cluster_state import (
    cluster_mutex,
    effective_cluster_owner,
    ensure_node_keypair,
    load_cluster_config,
    merge_remote_peers,
    normalize_admins_list,
    normalize_member_permissions,
    save_cluster_config,
    sign_cluster_headers,
    sign_worker_headers,
)
from utils import s3_client
from utils.s3_client import redact_cloud_secrets
from utils.sync_manifest import (
    apply_staged_sync,
    build_manifest,
    compute_sync_plan,
    load_manifest_cache,
    manifest_stat_cache_path,
    record_applied_manifest_cache,
    recover_incomplete_sync_rollbacks,
    save_manifest_cache,
    sha256_file,
    stage_has_verified_file,
    staging_dir_for,
    validate_rel_posix,
    verify_manifest_digest,
    write_staged_file_from_stream,
)

AZURE_API_VERSION = "2026-04-06"
BLOCK_THRESHOLD_BYTES = 16 * 1024 * 1024
BLOCK_CHUNK_BYTES = 8 * 1024 * 1024
_TRANSIENT_HTTP_STATUSES = frozenset({408, 429, 500, 502, 503, 504})
_THREAD_LOCAL = threading.local()


def _http_session():
    sess = getattr(_THREAD_LOCAL, "session", None)
    if sess is None and requests is not None:
        from requests.adapters import HTTPAdapter
        sess = requests.Session()
        adapter = HTTPAdapter(pool_connections=32, pool_maxsize=32)
        sess.mount("https://", adapter)
        sess.mount("http://", adapter)
        _THREAD_LOCAL.session = sess
    return sess


def is_presign_mode(cfg: dict[str, Any]) -> bool:
    """Return True when Cloud object access must use short-lived Worker-minted presigned URLs."""
    mode = str(cfg.get("cloud_auth_mode") or "").strip().lower()
    if mode == "presign":
        return True
    if mode == "legacy":
        return False
    explicit = str(cfg.get("cloud_storage_type") or "").strip().lower()
    has_direct = bool(str(cfg.get("cloud_blob_sas_url") or "").strip() or s3_client.s3_configured(cfg))
    return bool(explicit == "presign" and not has_direct)


def _cloud_storage_kind(cfg: dict[str, Any]) -> str:
    if is_presign_mode(cfg):
        return "presign"
    explicit = str(cfg.get("cloud_storage_type") or "").strip().lower()
    if explicit == "s3" and s3_client.s3_configured(cfg):
        return "s3"
    if str(cfg.get("cloud_blob_sas_url") or "").strip():
        return "azure"
    if s3_client.s3_configured(cfg):
        return "s3"
    return ""


def cloud_configured(cfg: dict[str, Any]) -> bool:
    return bool(
        str(cfg.get("cloud_coordinator_url") or "").strip()
        and _cloud_storage_kind(cfg)
        and str(cfg.get("cluster_secret") or "").strip()
    )


def _append_url_query(url: str, extra_query: str) -> str:
    if not extra_query:
        return url
    parsed = urlparse(url)
    q = f"{parsed.query}&{extra_query}" if parsed.query else extra_query
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", q, ""))


def _scoped_blob(cfg: dict[str, Any], rel_blob: str) -> str:
    pref = str(cfg.get("cloud_prefix") or "").strip().strip("/")
    clean = str(rel_blob).lstrip("/")
    return f"{pref}/{clean}" if pref else clean


def _blob_url(sas_container_url: str, blob_name: str, extra_query: str = "") -> str:
    parsed = urlparse(str(sas_container_url).strip())
    encoded_blob = quote(blob_name.lstrip("/"), safe="/-_.~")
    base_path = parsed.path.rstrip("/") + "/" + encoded_blob
    q = parsed.query
    if extra_query:
        q = f"{q}&{extra_query}" if q else extra_query
    return urlunparse((parsed.scheme, parsed.netloc, base_path, "", q, ""))


def _short_network_error(exc: Exception) -> str:
    s = redact_cloud_secrets(str(exc or "").strip())
    low = s.lower()
    if any(k in low for k in ("nameresolutionerror", "failed to resolve", "getaddrinfo failed", "name or service not known")):
        return "No internet / DNS lookup failed"
    if "timed out" in low or "timeout" in low:
        return "Connection timed out"
    if "connectionrefusederror" in low or "actively refused" in low or "connection refused" in low:
        return "Connection refused"
    if "network is unreachable" in low or "errno 101" in low or "winerror 10051" in low:
        return "Network unreachable (offline)"
    first_line = s.splitlines()[0] if s else exc.__class__.__name__
    return first_line[:140]


_WORKER_ED_V2_CAPS: dict[tuple[str, str], bool] = {}
_WORKER_CAPS_LOCK = threading.Lock()


def _record_worker_caps(cfg: dict[str, Any], caps: Any) -> None:
    if not isinstance(caps, dict):
        return
    coord = str(cfg.get("cloud_coordinator_url") or "").strip().rstrip("/")
    cid = str(cfg.get("cluster_id") or "my-smp")
    if coord:
        with _WORKER_CAPS_LOCK:
            _WORKER_ED_V2_CAPS[(coord, cid)] = bool(caps.get("ed25519_sig_v2"))


def _worker_sig_version(cfg: dict[str, Any]) -> int:
    coord = str(cfg.get("cloud_coordinator_url") or "").strip().rstrip("/")
    cid = str(cfg.get("cluster_id") or "my-smp")
    with _WORKER_CAPS_LOCK:
        cached = _WORKER_ED_V2_CAPS.get((coord, cid))
    return 2 if cached is True else 1


def _do_request(
    cfg: dict[str, Any],
    method: str,
    action: str,
    payload: dict[str, Any] | None = None,
    timeout: float = 10.0,
) -> tuple[bool, int, dict[str, Any]]:
    if requests is None:
        return False, 0, {"ok": False, "msg": "requests package missing"}
    coord = str(cfg.get("cloud_coordinator_url") or "").strip().rstrip("/")
    secret = str(cfg.get("cluster_secret") or "")
    cid = str(cfg.get("cluster_id") or "my-smp")
    if not coord or not secret:
        return False, 0, {"ok": False, "msg": "Cloud coordinator URL or secret missing"}

    path = f"/v1/cluster/{cid}/{action}"
    body = b"" if method.upper() == "GET" else json.dumps(payload or {}, separators=(",", ":")).encode("utf-8")
    headers = sign_cluster_headers(secret, method.upper(), path, body)
    if method.upper() != "GET":
        headers["Content-Type"] = "application/json"
        nid_self = str(cfg.get("node_id") or "").strip()
        if nid_self:
            if action != "capabilities":
                with _WORKER_CAPS_LOCK:
                    cap_known = (coord, cid) in _WORKER_ED_V2_CAPS
                if not cap_known:
                    ok_cap, _, caps_data = fetch_cloud_capabilities(cfg)
                    if ok_cap and isinstance(caps_data, dict):
                        _record_worker_caps(cfg, caps_data)
                    else:
                        with _WORKER_CAPS_LOCK:
                            _WORKER_ED_V2_CAPS.setdefault((coord, cid), False)
            sig_ver = _worker_sig_version(cfg)
            headers.update(sign_worker_headers(nid_self, action, body, cluster_id=cid, sig_version=sig_ver))

    try:
        r = requests.request(
            method.upper(),
            f"{coord}{path}",
            data=(body if body else None),
            headers=headers,
            timeout=timeout,
            allow_redirects=False,
        )
        try:
            data = r.json()
        except Exception:
            data = {"ok": False, "msg": r.text[:300]}
        if r.status_code == 401 and isinstance(data, dict) and "timestamp" in str(data.get("msg") or "").lower():
            data["msg"] = (
                f"{data.get('msg')} — check system UTC clock sync "
                "(Windows dual-boot: run 'w32tm /resync /force' as Admin or click 'Sync now' in Settings -> Date & time)."
            )
        if 200 <= r.status_code < 300 and isinstance(data, dict) and isinstance(data.get("capabilities"), dict):
            _record_worker_caps(cfg, data["capabilities"])
        return (200 <= r.status_code < 300 and bool(data.get("ok"))), r.status_code, data
    except Exception as e:
        return False, 0, {"ok": False, "msg": _short_network_error(e)}


def _local_node_meta(cfg: dict[str, Any]) -> dict[str, Any]:
    port = int(cfg.get("agent_port") or 7842)
    eps: list[str] = []
    try:
        from utils.providers_win import collect_tailscale_info, get_lan_ipv4
        ts = collect_tailscale_info()
        if ts.get("ipv4"):
            eps.append(f"{ts['ipv4']}:{port}")
        lan = get_lan_ipv4()
        if lan and lan != "127.0.0.1":
            ep = f"{lan}:{port}"
            if ep not in eps:
                eps.append(ep)
    except Exception:
        pass
    return {
        "endpoints": eps,
        "port": port,
        "os": str(cfg.get("os") or ""),
    }


def _sync_peers_from_cloud_state(cfg: dict[str, Any], state: dict[str, Any]) -> None:
    if not isinstance(state, dict):
        return
    remote_admins = normalize_admins_list(state.get("admins"))
    remote_owner = str(state.get("cluster_owner") or "").strip() or (remote_admins[0] if remote_admins else "")
    has_remote_perms = isinstance(state.get("member_permissions"), dict)
    remote_perms = normalize_member_permissions(state.get("member_permissions")) if has_remote_perms else {}
    has_remote_revoked = isinstance(state.get("revoked_peers"), list)
    remote_revoked = sorted({str(x).strip() for x in (state.get("revoked_peers") or []) if str(x).strip()}) if has_remote_revoked else []
    cur_admins = normalize_admins_list(cfg.get("admins"))
    cur_owner = str(cfg.get("cluster_owner") or "").strip()
    cur_perms = normalize_member_permissions(cfg.get("member_permissions"))
    cur_revoked = sorted({str(x).strip() for x in (cfg.get("revoked_peers") or []) if str(x).strip()})
    cur_pending_rev = sorted({str(x).strip() for x in (cfg.get("pending_revocations") or []) if str(x).strip()})
    rem_rev_set = set(remote_revoked)
    still_pending_rev = sorted(x for x in cur_pending_rev if x not in rem_rev_set) if has_remote_revoked else cur_pending_rev
    effective_revoked = sorted(rem_rev_set | set(still_pending_rev)) if has_remote_revoked else cur_revoked
    rev_set = set(effective_revoked)
    need_prune = has_remote_revoked and (
        effective_revoked != cur_revoked
        or still_pending_rev != cur_pending_rev
        or any(str(k).strip() in rev_set for k in (cfg.get("peers") or {}))
        or any(a in rev_set for a in cur_admins)
        or any(str(k).strip() in rev_set for k in cur_perms)
    )
    need_save = (
        (remote_admins and remote_admins != cur_admins)
        or (remote_owner and remote_owner != cur_owner)
        or (has_remote_perms and remote_perms != cur_perms)
        or need_prune
    )
    if need_save:
        try:
            with cluster_mutex(timeout_seconds=5.0):
                cur = load_cluster_config()
                changed = False
                if remote_admins and remote_admins != normalize_admins_list(cur.get("admins")):
                    cur["admins"] = remote_admins
                    changed = True
                if remote_owner and remote_owner != str(cur.get("cluster_owner") or "").strip():
                    cur["cluster_owner"] = remote_owner
                    changed = True
                if has_remote_perms and remote_perms != normalize_member_permissions(cur.get("member_permissions")):
                    cur["member_permissions"] = remote_perms
                    changed = True
                if has_remote_revoked:
                    disk_pend = sorted({str(x).strip() for x in (cur.get("pending_revocations") or []) if str(x).strip()})
                    disk_still_pend = sorted(x for x in disk_pend if x not in rem_rev_set)
                    disk_eff_rev = sorted(rem_rev_set | set(disk_still_pend))
                    disk_eff_set = set(disk_eff_rev)
                    disk_rev = sorted({str(x).strip() for x in (cur.get("revoked_peers") or []) if str(x).strip()})
                    if disk_eff_rev != disk_rev:
                        cur["revoked_peers"] = disk_eff_rev
                        changed = True
                    if disk_still_pend != disk_pend:
                        cur["pending_revocations"] = disk_still_pend
                        changed = True
                    if isinstance(cur.get("peers"), dict):
                        pruned_peers = {k: v for k, v in cur["peers"].items() if str(k).strip() not in disk_eff_set}
                        if len(pruned_peers) != len(cur["peers"]):
                            cur["peers"] = pruned_peers
                            changed = True
                    if isinstance(cur.get("admins"), list):
                        pruned_admins = [a for a in normalize_admins_list(cur.get("admins")) if a not in disk_eff_set]
                        if pruned_admins != normalize_admins_list(cur.get("admins")):
                            cur["admins"] = pruned_admins
                            changed = True
                    if isinstance(cur.get("member_permissions"), dict):
                        pruned_mp = {k: v for k, v in cur["member_permissions"].items() if str(k).strip() not in disk_eff_set}
                        if len(pruned_mp) != len(cur["member_permissions"]):
                            cur["member_permissions"] = pruned_mp
                            changed = True
                if changed:
                    save_cluster_config(cur)
                effective_revoked = sorted({str(x).strip() for x in (cur.get("revoked_peers") or []) if str(x).strip()}) if has_remote_revoked else effective_revoked
                still_pending_rev = sorted({str(x).strip() for x in (cur.get("pending_revocations") or []) if str(x).strip()}) if has_remote_revoked else still_pending_rev
                rev_set = set(effective_revoked)
            if remote_admins:
                cfg["admins"] = remote_admins
            if remote_owner:
                cfg["cluster_owner"] = remote_owner
            if has_remote_perms:
                cfg["member_permissions"] = remote_perms
            if has_remote_revoked:
                cfg["revoked_peers"] = effective_revoked
                cfg["pending_revocations"] = still_pending_rev
                if isinstance(cfg.get("peers"), dict):
                    cfg["peers"] = {k: v for k, v in cfg["peers"].items() if str(k).strip() not in rev_set}
                if isinstance(cfg.get("admins"), list):
                    cfg["admins"] = [a for a in normalize_admins_list(cfg.get("admins")) if a not in rev_set]
                if isinstance(cfg.get("member_permissions"), dict):
                    cfg["member_permissions"] = {k: v for k, v in cfg["member_permissions"].items() if str(k).strip() not in rev_set}
        except Exception:
            pass
    if isinstance(state.get("peers"), dict):
        merge_remote_peers(cfg, state["peers"], persist=True)
    if isinstance(state.get("public_keys"), dict):
        pk_peers = {
            str(pid).strip(): {"name": str((state.get("peers") or {}).get(pid, {}).get("name") or pid), "public_key": str(pk).strip()}
            for pid, pk in state["public_keys"].items()
            if str(pid).strip() and str(pk).strip() and str(pid).strip() != str(cfg.get("node_id") or "").strip()
        }
        if pk_peers:
            merge_remote_peers(cfg, pk_peers, persist=True)


def fetch_cloud_state(cfg: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
    ok, code, data = _do_request(cfg, "GET", "state", timeout=8.0)
    if not ok:
        return False, str(data.get("msg") or f"HTTP {code}"), {}
    st = dict(data.get("state") or {})
    _sync_peers_from_cloud_state(cfg, st)
    return True, "OK", st


def fetch_cloud_capabilities(cfg: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
    """Query coordinator capabilities (e.g. cloud_presign support) without exposing secrets."""
    ok, code, data = _do_request(cfg, "GET", "capabilities", timeout=6.0)
    if ok and isinstance(data.get("capabilities"), dict):
        return True, "OK", dict(data["capabilities"])
    if code == 404:
        ok_s, msg_s, data_s = _do_request(cfg, "GET", "state", timeout=6.0)
        if ok_s:
            caps = data_s.get("capabilities")
            if isinstance(caps, dict):
                return True, "OK", dict(caps)
            return True, "Legacy coordinator", {"cloud_presign": False, "storage_type": ""}
        return False, msg_s, {}
    return False, str(data.get("msg") or f"HTTP {code}"), {}


_PRESIGN_BATCH_SIZE = 50
_MAX_PRESIGN_EXPIRES_S = 300


def request_presigned_urls(
    cfg: dict[str, Any],
    items: list[dict[str, Any]],
    *,
    expires_s: int = _MAX_PRESIGN_EXPIRES_S,
) -> dict[str, Any]:
    """Request short-lived, scope-bound storage URLs from Worker /presign (no silent legacy downgrade)."""
    if not items:
        return {"storage_type": "", "prefix": "", "urls": []}
    ttl = int(expires_s)
    if ttl < 1 or ttl > _MAX_PRESIGN_EXPIRES_S:
        raise ValueError(f"Presigned URL expiry must be between 1 and {_MAX_PRESIGN_EXPIRES_S} seconds")
    nid = str(cfg.get("node_id") or "").strip()
    if not nid:
        raise RuntimeError("Local node_id missing for presigned URL request")

    all_urls: list[dict[str, Any]] = []
    storage_type = ""
    scoped_prefix = ""
    for start in range(0, len(items), _PRESIGN_BATCH_SIZE):
        chunk = items[start : start + _PRESIGN_BATCH_SIZE]
        payload = {"requester_id": nid, "expires_s": ttl, "requests": chunk}
        ok, code, data = _do_request(cfg, "POST", "presign", payload=payload, timeout=12.0)
        if not ok:
            raise RuntimeError(f"Worker presign rejected (HTTP {code}): {redact_cloud_secrets(data.get('msg') or 'error')}")
        storage_type = str(data.get("storage_type") or storage_type).strip().lower()
        if "prefix" in data:
            scoped_prefix = str(data.get("prefix") or "").strip().strip("/")
        urls = data.get("urls")
        if not isinstance(urls, list) or len(urls) != len(chunk):
            raise RuntimeError("Worker presign returned malformed url list")
        all_urls.extend(urls)
    return {"storage_type": storage_type, "prefix": scoped_prefix, "urls": all_urls}


def acquire_cloud_lock(
    cfg: dict[str, Any],
    *,
    expected_epoch: int | None = None,
    active_providers: list[str] | None = None,
    joining_addresses: dict[str, str] | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    meta = _local_node_meta(cfg)
    payload: dict[str, Any] = {
        "requester_id": cfg["node_id"],
        "requester_name": cfg["node_name"],
        "active_providers": active_providers or [],
        "joining_addresses": joining_addresses or {},
        "endpoints": meta["endpoints"],
        "port": meta["port"],
        "os": meta["os"],
    }
    if expected_epoch is not None:
        payload["expected_epoch"] = int(expected_epoch)
    ok, code, data = _do_request(cfg, "POST", "acquire", payload=payload, timeout=10.0)
    st = dict(data.get("state") or {})
    _sync_peers_from_cloud_state(cfg, st)
    if not ok:
        return False, str(data.get("msg") or f"Acquire failed (HTTP {code})"), st
    return True, "Acquired cloud lock", st


_LEASE_THREAD_STATE = threading.local()


def reserve_cloud_start(
    cfg: dict[str, Any],
    *,
    phase: str = "starting",
    detail: str = "",
    ttl_s: int = 1200,
    lease_id: str = "",
) -> tuple[bool, str, dict[str, Any]]:
    """Reserve a short-lived pending_start lease in Cloud DO; degrades gracefully on legacy workers (404)."""
    if not cloud_configured(cfg):
        return True, "Cloud not configured", {}
    payload: dict[str, Any] = {
        "requester_id": cfg["node_id"],
        "requester_name": cfg["node_name"],
        "phase": phase,
        "detail": detail,
        "ttl_s": int(ttl_s),
    }
    if lease_id:
        payload["lease_id"] = lease_id
    ok, code, data = _do_request(
        cfg,
        "POST",
        "reserve",
        payload=payload,
        timeout=8.0,
    )
    _LEASE_THREAD_STATE.last_reserve_code = int(code)
    st = dict(data.get("state") or {})
    if code == 404:
        return True, "Legacy coordinator without reserve endpoint", st
    if not ok:
        return False, str(data.get("msg") or f"Reserve rejected (HTTP {code})"), st
    return True, "Reserved start lease", st


def release_cloud_reservation(cfg: dict[str, Any], *, lease_id: str = "") -> None:
    if not cloud_configured(cfg):
        return
    payload: dict[str, Any] = {"node_id": cfg["node_id"]}
    if lease_id:
        payload["lease_id"] = lease_id
    try:
        _do_request(
            cfg,
            "POST",
            "release-reserve",
            payload=payload,
            timeout=5.0,
        )
    except Exception:
        pass


class _CloudLeaseHeartbeat:
    """Acquire a unique Cloud DO reservation and keep renewing it on a background timer thread."""

    def __init__(
        self,
        cfg: dict[str, Any],
        *,
        phase: str,
        detail: str,
        ttl_s: int = 900,
        renew_interval_s: float = 120.0,
        enabled: bool = True,
    ) -> None:
        self.cfg = cfg
        self.phase = phase
        self.detail = detail
        self.ttl_s = ttl_s
        self.renew_interval_s = max(0.05, float(renew_interval_s))
        self.enabled = enabled
        self.lease_id = secrets.token_hex(12)
        self.acquired = False
        self.acquire_msg = ""
        self.acquire_state: dict[str, Any] = {}
        self.lost_error = ""
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _call_reserve_with_code(self) -> tuple[bool, int | None, str, dict[str, Any]]:
        _LEASE_THREAD_STATE.last_reserve_code = None
        try:
            res = reserve_cloud_start(
                self.cfg,
                phase=self.phase,
                detail=self.detail,
                ttl_s=self.ttl_s,
                lease_id=self.lease_id,
            )
        except TypeError:
            res = reserve_cloud_start(
                self.cfg,
                phase=self.phase,
                detail=self.detail,
                ttl_s=self.ttl_s,
            )
        code = getattr(_LEASE_THREAD_STATE, "last_reserve_code", None)
        return bool(res[0]), code, str(res[1]), res[2]

    def _call_release(self) -> None:
        try:
            release_cloud_reservation(self.cfg, lease_id=self.lease_id)
        except TypeError:
            release_cloud_reservation(self.cfg)

    def _beat(self) -> None:
        consecutive_failures = 0
        while not self._stop.wait(self.renew_interval_s):
            ok_r, code_r, msg_r, _ = self._call_reserve_with_code()
            if ok_r:
                consecutive_failures = 0
                continue
            consecutive_failures += 1
            # Retry transient network failures (code == 0) and 5xx server errors; abort immediately on real rejections (e.g. 409).
            is_transient = (
                (code_r == 0 or (isinstance(code_r, int) and 500 <= code_r < 600))
                if code_r is not None
                else ("HTTP 0" in msg_r or "timed out" in msg_r.lower())
            )
            if not is_transient:
                self.lost_error = msg_r or "Cloud reservation rejected during renewal"
                return
            if consecutive_failures >= 3:
                self.lost_error = msg_r or "Cloud reservation renewal failed repeatedly"
                return

    def acquire(self) -> tuple[bool, str, dict[str, Any]]:
        if not self.enabled:
            return True, "", {}
        ok, _code, msg, st = self._call_reserve_with_code()
        self.acquire_msg = msg
        self.acquire_state = st
        if not ok:
            return False, msg, st
        self.acquired = True
        self._thread = threading.Thread(target=self._beat, name=f"pmw-lease-{self.phase}", daemon=True)
        self._thread.start()
        return True, msg, st

    def close(self) -> None:
        self._stop.set()
        if self._thread is not None and self._thread.is_alive():
            # Wait beyond reserve_cloud_start's 8s HTTP timeout so an in-flight renewal
            # cannot arrive after release-reserve and re-lock the cluster for 15 minutes.
            self._thread.join(timeout=9.0)
        if self.acquired:
            self._call_release()
            self.acquired = False


def mark_cloud_stopped(cfg: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
    ok, code, data = _do_request(
        cfg,
        "POST",
        "mark-stopped",
        payload={"node_id": cfg["node_id"]},
        timeout=8.0,
    )
    st = dict(data.get("state") or {})
    _sync_peers_from_cloud_state(cfg, st)
    return ok, str(data.get("msg") or f"HTTP {code}"), st


def abort_cloud_start(cfg: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
    """Restore pre-start Cloud sync state if local Minecraft startup fails right after acquire."""
    ok, code, data = _do_request(
        cfg,
        "POST",
        "abort-start",
        payload={"node_id": cfg["node_id"]},
        timeout=8.0,
    )
    if code == 404:
        return mark_cloud_stopped(cfg)
    st = dict(data.get("state") or {})
    _sync_peers_from_cloud_state(cfg, st)
    return ok, str(data.get("msg") or f"HTTP {code}"), st


def mark_cloud_synced(
    cfg: dict[str, Any],
    *,
    manifest_sha256: str,
    backup_file: str = "",
    expected_epoch: int | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    meta = _local_node_meta(cfg)
    payload: dict[str, Any] = {
        "node_id": cfg["node_id"],
        "node_name": cfg["node_name"],
        "manifest_sha256": manifest_sha256,
        "backup_file": backup_file,
        "endpoints": meta["endpoints"],
        "port": meta["port"],
        "os": meta["os"],
    }
    if expected_epoch is not None:
        payload["expected_epoch"] = int(expected_epoch)
    ok, code, data = _do_request(
        cfg,
        "POST",
        "mark-synced",
        payload=payload,
        timeout=10.0,
    )
    st = dict(data.get("state") or {})
    _sync_peers_from_cloud_state(cfg, st)
    return ok, str(data.get("msg") or f"HTTP {code}"), st


def commit_cloud_p2p_transfer(
    cfg: dict[str, Any],
    *,
    new_owner_id: str,
    new_owner_name: str,
    expected_epoch: int | None,
    manifest_sha256: str = "",
    from_owner_id: str = "",
    transfer_grant: dict[str, Any] | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    meta = _local_node_meta(cfg)
    payload: dict[str, Any] = {
        "new_owner_id": new_owner_id,
        "new_owner_name": new_owner_name,
        "manifest_sha256": manifest_sha256,
        "endpoints": meta["endpoints"],
        "port": meta["port"],
        "os": meta["os"],
    }
    if from_owner_id:
        payload["from_owner_id"] = from_owner_id
    if expected_epoch is not None:
        payload["expected_epoch"] = int(expected_epoch)
    if isinstance(transfer_grant, dict) and transfer_grant:
        payload["transfer_grant"] = dict(transfer_grant)
    ok, code, data = _do_request(cfg, "POST", "commit-transfer", payload=payload, timeout=10.0)
    st = dict(data.get("state") or {})
    _sync_peers_from_cloud_state(cfg, st)
    return ok, str(data.get("msg") or f"HTTP {code}"), st


def register_cloud_peer(
    cfg: dict[str, Any],
    *,
    node_id: str = "",
    node_name: str = "",
    endpoints: list[str] | None = None,
    port: int | None = None,
    os_name: str = "",
    invite_grant: dict[str, Any] | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    meta = _local_node_meta(cfg)
    target_nid = node_id or cfg["node_id"]
    payload: dict[str, Any] = {
        "node_id": target_nid,
        "node_name": node_name or cfg["node_name"],
        "endpoints": meta["endpoints"] if endpoints is None else list(endpoints),
        "port": int(port or meta["port"]),
        "os": os_name or meta["os"],
    }
    if isinstance(invite_grant, dict) and invite_grant:
        payload["invite_grant"] = dict(invite_grant)
    if target_nid == cfg.get("node_id"):
        try:
            _, _, my_pub = ensure_node_keypair()
            payload["public_key"] = my_pub
        except Exception:
            pass
    else:
        peer_pk = str(((cfg.get("peers") or {}).get(target_nid) or {}).get("public_key") or "").strip()
        if peer_pk:
            payload["public_key"] = peer_pk
    admins = normalize_admins_list(cfg.get("admins"))
    if admins:
        payload["admins"] = admins
    owner_id = effective_cluster_owner(cfg)
    if owner_id:
        payload["cluster_owner"] = owner_id
    ok, code, data = _do_request(
        cfg,
        "POST",
        "register-peer",
        payload=payload,
        timeout=8.0,
    )
    st = dict(data.get("state") or {})
    _sync_peers_from_cloud_state(cfg, st)
    return ok, str(data.get("msg") or f"HTTP {code}"), st


def remove_cloud_peer(cfg: dict[str, Any], node_id: str) -> tuple[bool, str, dict[str, Any]]:
    ok, code, data = _do_request(
        cfg,
        "POST",
        "remove-peer",
        payload={"node_id": str(node_id).strip(), "requester_id": str(cfg.get("node_id") or "").strip()},
        timeout=8.0,
    )
    st = dict(data.get("state") or {})
    if ok and data.get("warning"):
        print(f"[WARN] {data['warning']}", file=sys.stderr)
    return ok, str(data.get("msg") or f"HTTP {code}"), st


def set_cloud_admins(cfg: dict[str, Any], admins: list[str]) -> tuple[bool, str, dict[str, Any]]:
    clean = normalize_admins_list(admins)
    ok, code, data = _do_request(
        cfg,
        "POST",
        "set-admins",
        payload={"requester_id": str(cfg.get("node_id") or "").strip(), "admins": clean},
        timeout=8.0,
    )
    st = dict(data.get("state") or {})
    _sync_peers_from_cloud_state(cfg, st)
    return ok, str(data.get("msg") or f"HTTP {code}"), st


def set_cloud_owner(cfg: dict[str, Any], new_owner: str) -> tuple[bool, str, dict[str, Any]]:
    ok, code, data = _do_request(
        cfg,
        "POST",
        "transfer-owner",
        payload={"requester_id": str(cfg.get("node_id") or "").strip(), "new_owner": str(new_owner or "").strip()},
        timeout=8.0,
    )
    st = dict(data.get("state") or {})
    _sync_peers_from_cloud_state(cfg, st)
    return ok, str(data.get("msg") or f"HTTP {code}"), st


def set_cloud_permissions(
    cfg: dict[str, Any],
    target_id: str,
    permissions: dict[str, bool],
) -> tuple[bool, str, dict[str, Any]]:
    ok, code, data = _do_request(
        cfg,
        "POST",
        "set-permissions",
        payload={
            "requester_id": str(cfg.get("node_id") or "").strip(),
            "target_id": str(target_id or "").strip(),
            "permissions": dict(permissions or {}),
        },
        timeout=8.0,
    )
    st = dict(data.get("state") or {})
    _sync_peers_from_cloud_state(cfg, st)
    return ok, str(data.get("msg") or f"HTTP {code}"), st


def recover_cloud_lock(cfg: dict[str, Any], *, manifest_sha256: str = "") -> tuple[bool, str, dict[str, Any]]:
    ok, code, data = _do_request(
        cfg,
        "POST",
        "recover",
        payload={
            "requester_id": cfg["node_id"],
            "requester_name": cfg["node_name"],
            "confirm_peer_offline": True,
            "manifest_sha256": manifest_sha256,
        },
        timeout=10.0,
    )
    return ok, str(data.get("msg") or f"HTTP {code}"), dict(data.get("state") or {})


def _blob_exists_with_size(sas_url: str, blob_name: str, expected_size: int | None = None) -> bool:
    sess = _http_session()
    if sess is None:
        return False
    url = _blob_url(sas_url, blob_name)
    r = sess.head(url, headers={"x-ms-version": AZURE_API_VERSION}, timeout=15.0, allow_redirects=False)
    if r.status_code == 200:
        if expected_size is None:
            return True
        cl = r.headers.get("Content-Length")
        if cl is not None and int(cl) == int(expected_size):
            return True
    return False


def pin_cloud_manifest(
    cfg: dict[str, Any],
    manifest_sha256: str = "",
    *,
    unpin: bool = False,
    object_shas: list[str] | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    """Pin or unpin an owner-trusted Cloud recovery manifest (and its object refs) so cleanup/delete cannot evict it."""
    if not cloud_configured(cfg):
        return False, "Cloud coordinator / storage not configured", {}
    sha = str(manifest_sha256 or "").lower().strip()
    if not sha:
        ok_cs, msg_cs, cstate = fetch_cloud_state(cfg)
        if not ok_cs:
            return False, f"Cloud coordinator unreachable: {msg_cs}", {}
        sha = str(cstate.get("manifest_sha256") or "").lower().strip()
    if not _HEX64_RE.match(sha):
        return False, "Invalid or missing 64-hex manifest SHA-256 to pin", {}

    payload: dict[str, Any] = {
        "requester_id": str(cfg.get("node_id") or "").strip(),
        "manifest_sha256": sha,
        "unpin": bool(unpin),
    }
    if not unpin:
        refs = list(object_shas) if object_shas is not None else []
        fetch_warn = ""
        if not refs:
            # Best-effort fetch manifest metadata so Worker DO also blocks direct /presign DELETE on its chunks
            try:
                sk = _cloud_storage_kind(cfg)
                m_key = f"manifests/{sha}.json" if sk == "presign" else _scoped_blob(cfg, f"manifests/{sha}.json")
                sess = _http_session() or requests
                if sess is not None:
                    if sk == "presign":
                        pm_u = request_presigned_urls(cfg, [{"op": "get", "key": m_key}], expires_s=_MAX_PRESIGN_EXPIRES_S)["urls"][0]["url"]
                        r_m = sess.get(pm_u, timeout=15.0, allow_redirects=False)
                    elif sk == "s3":
                        r_m = s3_client.get_object_response(sess, cfg, m_key, timeout=15.0)
                    else:
                        r_m = sess.get(_blob_url(str(cfg.get("cloud_blob_sas_url") or ""), m_key), headers={"x-ms-version": AZURE_API_VERSION}, timeout=15.0, allow_redirects=False)
                    if r_m.status_code == 200:
                        m_obj = r_m.json()
                        if verify_manifest_digest(m_obj) and str(m_obj.get("manifest_sha256") or "").lower() == sha:
                            refs = sorted({
                                str(meta.get("sha256") or "").lower()
                                for meta in (m_obj.get("files") or {}).values()
                                if _HEX64_RE.match(str(meta.get("sha256") or "").lower())
                            })
                        else:
                            fetch_warn = "manifest digest mismatch or unreadable"
                    else:
                        fetch_warn = f"manifest HTTP {r_m.status_code}"
                else:
                    fetch_warn = "HTTP client unavailable"
            except Exception as exc:
                refs = []
                fetch_warn = redact_cloud_secrets(exc)[:100]
        if refs:
            if len(refs) <= 20000:
                payload["object_shas"] = refs
            else:
                print(
                    f"[WARN] Manifest {sha[:12]} references {len(refs)} objects (>20000 limit); "
                    "manifest itself is pinned, and cloud-cleanup still preserves all its objects.",
                    flush=True,
                )
        elif fetch_warn:
            print(
                f"[WARN] Could not fetch object list for manifest {sha[:12]} ({fetch_warn}); "
                "manifest will be pinned without object-level /presign DELETE protection. Re-run cloud-pin when online.",
                flush=True,
            )

    ok, code, data = _do_request(cfg, "POST", "pin-manifest", payload=payload, timeout=10.0)
    st = dict(data.get("state") or {})
    if ok:
        verb = "Unpinned" if unpin else "Pinned"
        suffix = f" (warning: object list not pinned: {fetch_warn})" if (not unpin and not refs and fetch_warn) else ""
        return True, f"{verb} trusted cloud recovery manifest {sha[:12]}{suffix}", st
    return False, str(data.get("msg") or f"pin-manifest failed (HTTP {code})"), st


def _upload_blob_bytes(
    sas_url: str,
    blob_name: str,
    data: bytes,
    content_type: str = "application/octet-stream",
    *,
    direct_url: str = "",
    extra_headers: dict[str, str] | None = None,
) -> None:
    sess = _http_session()
    if sess is None:
        raise RuntimeError("requests missing")
    url = direct_url or _blob_url(sas_url, blob_name)
    headers = {
        "x-ms-version": AZURE_API_VERSION,
        "x-ms-blob-type": "BlockBlob",
        "Content-Type": content_type,
    }
    if extra_headers:
        headers.update(extra_headers)
    for attempt in range(3):
        try:
            r = sess.put(url, data=data, headers=headers, timeout=120.0, allow_redirects=False)
            if r.status_code in (200, 201):
                return
            if r.status_code not in _TRANSIENT_HTTP_STATUSES or attempt == 2:
                raise RuntimeError(f"Blob upload failed for {blob_name} (HTTP {r.status_code}): {redact_cloud_secrets(r.text)[:200]}")
        except Exception as exc:
            if isinstance(exc, RuntimeError) and "Blob upload failed" in str(exc):
                raise
            if attempt == 2:
                raise RuntimeError(f"Blob upload failed for {blob_name}: {_short_network_error(exc)}") from exc
        time.sleep(0.4 * (attempt + 1))


def _upload_blob_file(
    sas_url: str,
    blob_name: str,
    fp: Path,
    expected_size: int,
    *,
    expected_sha256: str = "",
    direct_url: str = "",
    extra_headers: dict[str, str] | None = None,
) -> None:
    sess = _http_session()
    if sess is None:
        raise RuntimeError("requests missing")
    exp_sha = str(expected_sha256 or "").strip().lower()
    if expected_size <= BLOCK_THRESHOLD_BYTES:
        with open(fp, "rb") as fh:
            data = fh.read()
        if len(data) != expected_size:
            raise RuntimeError(f"{fp.name} size changed during upload (expected {expected_size}, got {len(data)}); retry push")
        if exp_sha and hashlib.sha256(data).hexdigest() != exp_sha:
            raise RuntimeError(f"{fp.name} changed during upload (SHA-256 mismatch); retry push")
        _upload_blob_bytes(sas_url, blob_name, data, direct_url=direct_url, extra_headers=extra_headers)
        return

    # Chunked Put Block + Put Block List for large files (region/jar files)
    block_ids: list[str] = []
    idx = 0
    stream_hash = hashlib.sha256()
    total_bytes = 0
    with open(fp, "rb") as fh:
        while True:
            chunk = fh.read(BLOCK_CHUNK_BYTES)
            if not chunk:
                break
            stream_hash.update(chunk)
            total_bytes += len(chunk)
            raw_id = f"{idx:08d}".encode("ascii")
            b64_id = base64.b64encode(raw_id).decode("ascii")
            block_ids.append(b64_id)
            extra_q = f"comp=block&blockid={requests.utils.quote(b64_id, safe='')}"
            b_url = _append_url_query(direct_url, extra_q) if direct_url else _blob_url(sas_url, blob_name, extra_q)
            for attempt in range(3):
                try:
                    r = sess.put(
                        b_url,
                        data=chunk,
                        headers={"x-ms-version": AZURE_API_VERSION},
                        timeout=180.0,
                        allow_redirects=False,
                    )
                    if r.status_code in (200, 201):
                        break
                    if r.status_code not in _TRANSIENT_HTTP_STATUSES or attempt == 2:
                        raise RuntimeError(f"Put Block failed for {blob_name} chunk {idx} (HTTP {r.status_code})")
                except Exception as exc:
                    if isinstance(exc, RuntimeError) and f"Put Block failed for {blob_name}" in str(exc):
                        raise
                    if attempt == 2:
                        raise RuntimeError(
                            f"Put Block failed for {blob_name} chunk {idx}: {_short_network_error(exc)}"
                        ) from exc
                time.sleep(0.4 * (attempt + 1))
            idx += 1

    if total_bytes != expected_size:
        raise RuntimeError(f"{fp.name} size changed during upload (expected {expected_size}, got {total_bytes}); retry push")
    if exp_sha and stream_hash.hexdigest() != exp_sha:
        raise RuntimeError(f"{fp.name} changed during upload (SHA-256 mismatch); retry push")

    xml_parts = ["<?xml version='1.0' encoding='utf-8'?><BlockList>"]
    for bid in block_ids:
        xml_parts.append(f"<Latest>{bid}</Latest>")
    xml_parts.append("</BlockList>")
    list_url = _append_url_query(direct_url, "comp=blocklist") if direct_url else _blob_url(sas_url, blob_name, "comp=blocklist")
    blocklist_bytes = "".join(xml_parts).encode("utf-8")
    bl_hdrs = {"x-ms-version": AZURE_API_VERSION, "Content-Type": "application/xml"}
    if extra_headers:
        bl_hdrs.update(extra_headers)
    for attempt in range(3):
        try:
            r_fin = sess.put(
                list_url,
                data=blocklist_bytes,
                headers=bl_hdrs,
                timeout=60.0,
                allow_redirects=False,
            )
            if r_fin.status_code in (200, 201):
                return
            if r_fin.status_code not in _TRANSIENT_HTTP_STATUSES or attempt == 2:
                raise RuntimeError(f"Put Block List failed for {blob_name} (HTTP {r_fin.status_code}): {redact_cloud_secrets(r_fin.text)[:200]}")
        except Exception as exc:
            if isinstance(exc, RuntimeError) and f"Put Block List failed for {blob_name}" in str(exc):
                raise
            if attempt == 2:
                raise RuntimeError(f"Put Block List failed for {blob_name}: {_short_network_error(exc)}") from exc
        time.sleep(0.4 * (attempt + 1))


def _parse_azure_blobs_xml(xml_bytes: bytes) -> tuple[dict[str, dict[str, Any]], str]:
    root = s3_client.safe_xml_fromstring(xml_bytes)
    existing: dict[str, dict[str, Any]] = {}
    for blob in root.findall("./Blobs/Blob"):
        name_el = blob.find("Name")
        len_el = blob.find("./Properties/Content-Length")
        lm_el = blob.find("./Properties/Last-Modified")
        if name_el is not None and name_el.text:
            bname = name_el.text.strip()
            blen = int(len_el.text.strip()) if (len_el is not None and len_el.text) else -1
            lm_str = lm_el.text.strip() if (lm_el is not None and lm_el.text) else ""
            lm_ts = 0.0
            if lm_str:
                try:
                    lm_ts = email.utils.parsedate_to_datetime(lm_str).timestamp()
                except Exception:
                    lm_ts = 0.0
            existing[bname] = {"size": blen, "last_modified": lm_str, "last_modified_ts": lm_ts}
    nm_el = root.find("NextMarker")
    marker = nm_el.text.strip() if (nm_el is not None and nm_el.text) else ""
    return existing, marker


def _list_container_blobs(sas_url: str, prefix: str = "objects/") -> dict[str, dict[str, Any]]:
    """List container blobs under prefix with size and last_modified timestamp."""
    if requests is None:
        return {}
    sess = _http_session() or requests
    existing: dict[str, dict[str, Any]] = {}
    marker = ""
    seen_markers: set[str] = set()
    while True:
        q = f"restype=container&comp=list&prefix={requests.utils.quote(prefix, safe='')}"
        if marker:
            if marker in seen_markers:
                raise RuntimeError(f"Azure Blob list ({prefix}) returned repeated marker; aborting pagination.")
            seen_markers.add(marker)
            q += f"&marker={requests.utils.quote(marker, safe='')}"
        parsed = urlparse(str(sas_url).strip())
        url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", f"{parsed.query}&{q}" if parsed.query else q, ""))
        r = None
        for attempt in range(3):
            try:
                r = sess.get(url, headers={"x-ms-version": AZURE_API_VERSION}, timeout=20.0, allow_redirects=False)
                if r.status_code == 200:
                    break
                if r.status_code not in _TRANSIENT_HTTP_STATUSES or attempt == 2:
                    raise RuntimeError(f"Azure Blob list ({prefix}) failed (HTTP {r.status_code}): {redact_cloud_secrets(r.text)[:200]}")
            except Exception as exc:
                if isinstance(exc, RuntimeError) and f"Azure Blob list ({prefix}) failed" in str(exc):
                    raise
                if attempt == 2:
                    raise RuntimeError(f"Azure Blob list ({prefix}) failed: {_short_network_error(exc)}") from exc
            time.sleep(0.4 * (attempt + 1))
        try:
            page_blobs, marker = _parse_azure_blobs_xml(r.content)
        except Exception as exc:
            raise RuntimeError(f"Azure Blob list ({prefix}) returned invalid XML: {exc}") from exc
        existing.update(page_blobs)
        if not marker:
            break
    return existing


def _presign_list_objects(cfg: dict[str, Any], prefix: str = "objects/") -> tuple[str, dict[str, dict[str, Any]]]:
    """List manifests/ or objects/ via short-lived Worker presigned URLs, normalizing keys relative to Worker prefix."""
    sess = _http_session() or requests
    if sess is None:
        raise RuntimeError("requests missing")
    existing: dict[str, dict[str, Any]] = {}
    cursor = ""
    seen_cursors: set[str] = set()
    storage_type = ""
    while True:
        req_item: dict[str, Any] = {"op": "list", "prefix": prefix}
        if cursor:
            if cursor in seen_cursors:
                raise RuntimeError(f"Presigned cloud list ({prefix}) returned repeated cursor; aborting pagination.")
            seen_cursors.add(cursor)
            if storage_type == "azure":
                req_item["marker"] = cursor
            else:
                req_item["continuation_token"] = cursor
        res_meta = request_presigned_urls(cfg, [req_item], expires_s=_MAX_PRESIGN_EXPIRES_S)
        storage_type = res_meta["storage_type"]
        scoped_pref = str(res_meta.get("prefix") or "").strip("/")
        strip_head = f"{scoped_pref}/" if scoped_pref else ""
        entry = res_meta["urls"][0]
        list_url = entry["url"]
        r = None
        for attempt in range(3):
            try:
                hdrs = {"x-ms-version": AZURE_API_VERSION} if storage_type == "azure" else {}
                r = sess.get(list_url, headers=hdrs, timeout=20.0, allow_redirects=False)
                if r.status_code == 200:
                    break
                if r.status_code not in _TRANSIENT_HTTP_STATUSES or attempt == 2:
                    raise RuntimeError(f"Presigned cloud list ({prefix}) failed (HTTP {r.status_code}): {redact_cloud_secrets(r.text)[:200]}")
            except Exception as exc:
                if isinstance(exc, RuntimeError) and f"Presigned cloud list ({prefix}) failed" in str(exc):
                    raise
                if attempt == 2:
                    raise RuntimeError(f"Presigned cloud list ({prefix}) failed: {_short_network_error(exc)}") from exc
            time.sleep(0.4 * (attempt + 1))

        if storage_type == "azure":
            try:
                raw_page, cursor = _parse_azure_blobs_xml(r.content)
            except Exception as exc:
                raise RuntimeError(f"Presigned cloud list ({prefix}) returned invalid XML: {exc}") from exc
        else:
            try:
                root = s3_client.safe_xml_fromstring(r.content)
            except Exception as exc:
                raise RuntimeError(f"Presigned cloud list ({prefix}) returned invalid XML: {exc}") from exc
            root_tag = root.tag.split("}", 1)[-1]
            if root_tag != "ListBucketResult":
                raise RuntimeError(f"Presigned cloud list ({prefix}) returned unexpected XML root '{root_tag}'")
            raw_page = {}
            is_trunc = False
            next_tok = ""
            for child in root:
                name_c = child.tag.split("}", 1)[-1]
                if name_c == "IsTruncated" and child.text:
                    is_trunc = child.text.strip().lower() == "true"
                elif name_c == "NextContinuationToken" and child.text:
                    next_tok = child.text.strip()
                elif name_c == "Contents":
                    k_val, sz_val, lm_str = "", -1, ""
                    for el in child:
                        en = el.tag.split("}", 1)[-1]
                        txt = (el.text or "").strip()
                        if en == "Key":
                            k_val = txt
                        elif en == "Size" and txt:
                            try:
                                sz_val = int(txt)
                            except ValueError:
                                sz_val = -1
                        elif en == "LastModified":
                            lm_str = txt
                    if k_val:
                        lm_ts = 0.0
                        if lm_str:
                            try:
                                lm_ts = datetime.datetime.fromisoformat(lm_str.replace("Z", "+00:00")).timestamp()
                            except Exception:
                                try:
                                    lm_ts = email.utils.parsedate_to_datetime(lm_str).timestamp()
                                except Exception:
                                    lm_ts = 0.0
                        raw_page[k_val] = {"size": sz_val, "last_modified": lm_str, "last_modified_ts": lm_ts}
            cursor = next_tok if is_trunc else ""

        for raw_k, meta in raw_page.items():
            if strip_head and not raw_k.startswith(strip_head):
                continue
            norm_k = raw_k[len(strip_head):] if strip_head else raw_k
            existing[norm_k] = meta
        if not cursor:
            break
    return storage_type, existing


def _make_presign_s3_signer(cfg: dict[str, Any]):
    """Build sign_fn callback for s3_client.upload_file multipart operations using short-lived Worker URLs."""
    def _sign(op: str, rel_key: str, qp: dict[str, str] | None, _payload_sha: str, extra_hdrs: dict[str, str] | None):
        item: dict[str, Any] = {"op": op, "key": rel_key}
        if qp:
            if "partNumber" in qp:
                item["part_number"] = int(qp["partNumber"])
            if "uploadId" in qp:
                item["upload_id"] = str(qp["uploadId"])
        res = request_presigned_urls(cfg, [item], expires_s=_MAX_PRESIGN_EXPIRES_S)
        hdrs = dict(extra_hdrs or {})
        hdrs.update(dict(res["urls"][0].get("required_headers") or {}))
        return res["urls"][0]["url"], hdrs
    return _sign


def _list_existing_object_blobs(sas_url: str, *, prefix: str = "objects/") -> dict[str, int]:
    """List existing objects/<sha256> blobs and sizes in one/few fast paginated calls."""
    try:
        raw = _list_container_blobs(sas_url, prefix=prefix)
        return {k: int(v.get("size", -1)) for k, v in raw.items()}
    except Exception:
        if getattr(_THREAD_LOCAL, "strict_list_errors", False):
            raise
        return {}


_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _mint_temp_delete_sas(sas_url: str, ttl_minutes: int = 20) -> str:
    """Use logged-in Azure CLI (`az`) on owner's host to mint a short-lived delete SAS in memory."""
    az_bin = shutil.which("az")
    if not az_bin:
        return ""
    parsed = urlparse(str(sas_url).strip())
    host_parts = (parsed.hostname or "").split(".")
    path_parts = [p for p in parsed.path.split("/") if p]
    if len(host_parts) < 2 or not path_parts:
        return ""
    account_name = host_parts[0]
    container_name = path_parts[0]

    r_key = subprocess.run(
        [az_bin, "storage", "account", "keys", "list", "--account-name", account_name, "--query", "[0].value", "-o", "tsv"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )
    account_key = r_key.stdout.strip()
    if r_key.returncode != 0 or not account_key:
        return ""

    expiry = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=ttl_minutes)).strftime("%Y-%m-%dT%H:%MZ")
    az_env = os.environ.copy()
    az_env["AZURE_STORAGE_KEY"] = account_key
    r_sas = subprocess.run(
        [
            az_bin,
            "storage",
            "container",
            "generate-sas",
            "--account-name",
            account_name,
            "--name",
            container_name,
            "--permissions",
            "dl",
            "--expiry",
            expiry,
            "-o",
            "tsv",
        ],
        env=az_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )
    sas_q = r_sas.stdout.strip().lstrip("?")
    if r_sas.returncode != 0 or not sas_q:
        return ""
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", sas_q, ""))


def _delete_blob(sas_url: str, blob_name: str, *, direct_url: str = "") -> None:
    sess = _http_session()
    if sess is None:
        raise RuntimeError("requests missing")
    url = direct_url or _blob_url(sas_url, blob_name)
    for attempt in range(3):
        try:
            r = sess.delete(url, headers={"x-ms-version": AZURE_API_VERSION}, timeout=30.0, allow_redirects=False)
            if r.status_code in (200, 202, 404):
                return
            if r.status_code not in _TRANSIENT_HTTP_STATUSES or attempt == 2:
                raise RuntimeError(f"Blob delete failed for {blob_name} (HTTP {r.status_code}): {redact_cloud_secrets(r.text)[:200]}")
        except Exception as exc:
            if isinstance(exc, RuntimeError) and f"Blob delete failed for {blob_name}" in str(exc):
                raise
            if attempt == 2:
                raise RuntimeError(f"Blob delete failed for {blob_name}: {_short_network_error(exc)}") from exc
        time.sleep(0.4 * (attempt + 1))


def cleanup_cloud_storage(
    cfg: dict[str, Any],
    *,
    keep_manifests: int = 5,
    dry_run: bool = False,
    admin_sas_url: str = "",
    admin_s3_access_key: str = "",
    admin_s3_secret_key: str = "",
    progress_cb: Callable[[int, str], None] | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    """Safely prune stale manifests and unreferenced object blobs, keeping the active + N newest manifests."""
    if not cloud_configured(cfg):
        return False, "Cloud coordinator / storage not configured", {}
    if requests is None:
        return False, "requests missing", {}

    def progress(pct: int, msg: str) -> None:
        if progress_cb:
            progress_cb(pct, msg)

    keep_n = max(1, int(keep_manifests))
    lease = _CloudLeaseHeartbeat(
        cfg,
        phase="cloud_cleanup",
        detail="Pruning unreferenced cloud blobs",
        ttl_s=900,
        enabled=(not dry_run),
    )
    if not dry_run:
        progress(5, "Acquiring Cloudflare Durable Object cleanup lock...")
        ok_rsv, msg_rsv, _ = lease.acquire()
        if not ok_rsv:
            return False, f"Refused cleanup: {msg_rsv}", {}

    try:
        progress(10, "Checking Cloudflare Durable Object cluster lock...")
        ok_cs, msg_cs, cstate = fetch_cloud_state(cfg)
        if not ok_cs:
            return False, f"Cloud coordinator unreachable (fail-closed): {msg_cs}", {}
        if str(cstate.get("mc_state") or "") != "stopped":
            return False, f"Refused cleanup: Minecraft is currently '{cstate.get('mc_state')}' on {cstate.get('owner_id')}.", {}
        if str(cstate.get("sync_state") or "") != "synced":
            return False, f"Refused cleanup: Cloud sync_state is '{cstate.get('sync_state')}' (expected 'synced').", {}
        active_sha = str(cstate.get("manifest_sha256") or "").lower().strip()
        if not _HEX64_RE.match(active_sha):
            return False, "Refused cleanup: Active cloud manifest SHA-256 is missing/invalid.", {}

        storage_kind = _cloud_storage_kind(cfg)
        read_sas = str(cfg.get("cloud_blob_sas_url") or "").strip()
        manifest_prefix = "manifests/" if storage_kind == "presign" else _scoped_blob(cfg, "manifests/")
        object_prefix = "objects/" if storage_kind == "presign" else _scoped_blob(cfg, "objects/")
        presign_backend = ""
        progress(15, "Listing cloud manifests...")
        if storage_kind == "presign":
            presign_backend, manifest_blobs = _presign_list_objects(cfg, prefix="manifests/")
        elif storage_kind == "s3":
            manifest_blobs = s3_client.list_objects(_http_session(), cfg, prefix=manifest_prefix)
        else:
            manifest_blobs = _list_container_blobs(read_sas, prefix=manifest_prefix)

        parsed_manifests: list[tuple[float, str, str]] = []
        for bname, meta in manifest_blobs.items():
            if not (bname.startswith(manifest_prefix) and bname.endswith(".json")):
                continue
            sha = bname[len(manifest_prefix) : -len(".json")].lower()
            if not _HEX64_RE.match(sha):
                continue
            parsed_manifests.append((float(meta.get("last_modified_ts") or 0.0), sha, bname))

        active_blob = f"{manifest_prefix}{active_sha}.json"
        if active_blob not in manifest_blobs:
            return False, f"Fail-closed: active manifest {active_blob} missing from cloud storage.", {}

        # Sort newest first; always preserve active_blob + owner-pinned trusted_manifests + newest keep_n non-pinned (counting active_blob)
        parsed_manifests.sort(key=lambda item: (item[0], item[1]), reverse=True)
        pinned_blobs: set[str] = set()
        for p_sha in (cstate.get("trusted_manifests") or []):
            p_clean = str(p_sha or "").lower().strip()
            if _HEX64_RE.match(p_clean):
                p_blob = f"{manifest_prefix}{p_clean}.json"
                if p_blob in manifest_blobs:
                    pinned_blobs.add(p_blob)
        kept_blobs: set[str] = {active_blob} | pinned_blobs
        recent_kept = 1
        for _, _, bname in parsed_manifests:
            if recent_kept >= keep_n:
                break
            if bname == active_blob or bname in pinned_blobs:
                continue
            kept_blobs.add(bname)
            recent_kept += 1

        stale_manifests = [bname for _, _, bname in parsed_manifests if bname not in kept_blobs]

        progress(30, f"Verifying {len(kept_blobs)} kept manifest(s) before pruning...")
        referenced_shas: set[str] = set()
        sess = _http_session()
        kept_sorted = sorted(kept_blobs)
        presign_get_urls: dict[str, str] = {}
        if storage_kind == "presign" and kept_sorted:
            p_res = request_presigned_urls(cfg, [{"op": "get", "key": b} for b in kept_sorted], expires_s=_MAX_PRESIGN_EXPIRES_S)
            presign_backend = p_res["storage_type"] or presign_backend
            presign_get_urls = {b: p_res["urls"][i]["url"] for i, b in enumerate(kept_sorted)}
        for bname in kept_sorted:
            expected_sha = bname[len(manifest_prefix) : -len(".json")].lower()
            if storage_kind == "presign":
                r_m = sess.get(presign_get_urls[bname], timeout=30.0, allow_redirects=False)
            elif storage_kind == "s3":
                r_m = s3_client.get_object_response(sess, cfg, bname, timeout=30.0)
            else:
                m_url = _blob_url(read_sas, bname)
                r_m = sess.get(m_url, headers={"x-ms-version": AZURE_API_VERSION}, timeout=30.0, allow_redirects=False)
            if r_m.status_code != 200:
                return False, f"Fail-closed abort: failed reading kept manifest {bname} (HTTP {r_m.status_code}).", {}
            try:
                manifest = r_m.json()
            except Exception as e:
                return False, f"Fail-closed abort: invalid JSON in kept manifest {bname}: {e}", {}
            if not verify_manifest_digest(manifest) or str(manifest.get("manifest_sha256") or "").lower() != expected_sha:
                return False, f"Fail-closed abort: checksum mismatch in kept manifest {bname}.", {}
            for meta in (manifest.get("files") or {}).values():
                fsha = str(meta.get("sha256") or "").lower()
                if _HEX64_RE.match(fsha):
                    referenced_shas.add(fsha)

        if not referenced_shas:
            return False, "Fail-closed abort: kept manifests resolved 0 referenced objects.", {}

        progress(50, "Scanning cloud storage objects for unreferenced stale data...")
        if storage_kind == "presign":
            presign_backend, obj_blobs = _presign_list_objects(cfg, prefix="objects/")
        elif storage_kind == "s3":
            obj_blobs = s3_client.list_objects(sess, cfg, prefix=object_prefix)
        else:
            obj_blobs = _list_container_blobs(read_sas, prefix=object_prefix)
        orphaned_objects: list[tuple[str, int]] = []
        kept_object_bytes = 0
        freed_bytes = 0
        for bname, meta in obj_blobs.items():
            if not bname.startswith(object_prefix):
                continue
            sha = bname[len(object_prefix) :].lower()
            if not _HEX64_RE.match(sha):
                continue
            sz = max(0, int(meta.get("size") or 0))
            if sha in referenced_shas:
                kept_object_bytes += sz
            else:
                orphaned_objects.append((bname, sz))
                freed_bytes += sz

        for bname in stale_manifests:
            freed_bytes += max(0, int((manifest_blobs.get(bname) or {}).get("size") or 0))

        summary: dict[str, Any] = {
            "dry_run": dry_run,
            "kept_manifests": len(kept_blobs),
            "deleted_manifests": len(stale_manifests),
            "kept_objects": len(obj_blobs) - len(orphaned_objects),
            "deleted_objects": len(orphaned_objects),
            "kept_mb": round(kept_object_bytes / (1024 * 1024), 2),
            "freed_bytes": freed_bytes,
            "freed_mb": round(freed_bytes / (1024 * 1024), 2),
        }

        if dry_run:
            progress(100, f"Dry-run: would delete {len(stale_manifests)} manifest(s) and {len(orphaned_objects)} object(s) ({summary['freed_mb']} MB)")
            return True, (
                f"Dry-run complete: would prune {len(stale_manifests)} old manifest(s) and "
                f"{len(orphaned_objects)} orphaned object(s) (~{summary['freed_mb']} MB), keeping {len(kept_blobs)} snapshot(s)."
            ), summary

        if not stale_manifests and not orphaned_objects:
            progress(100, f"Cloud already clean ({len(kept_blobs)} manifest(s), {summary['kept_objects']} object(s), {summary['kept_mb']} MB).")
            return True, f"Cloud already clean (0 orphaned objects; keeping {len(kept_blobs)} snapshot(s), {summary['kept_mb']} MB).", summary

        if storage_kind == "presign":
            del_targets = stale_manifests + [it[0] for it in orphaned_objects]
            del_url_map: dict[str, str] = {}
            if del_targets:
                p_del = request_presigned_urls(cfg, [{"op": "delete", "key": k} for k in del_targets], expires_s=_MAX_PRESIGN_EXPIRES_S)
                presign_backend = p_del["storage_type"] or presign_backend
                del_url_map = {k: p_del["urls"][i]["url"] for i, k in enumerate(del_targets)}

            def _do_delete(bname: str) -> None:
                u = del_url_map.get(bname)
                for attempt in range(2):
                    u = u or request_presigned_urls(cfg, [{"op": "delete", "key": bname}], expires_s=_MAX_PRESIGN_EXPIRES_S)["urls"][0]["url"]
                    try:
                        if presign_backend == "azure":
                            _delete_blob("", bname, direct_url=u)
                        else:
                            s3_client.delete_object(_http_session(), cfg, bname, presigned_url=u)
                        return
                    except RuntimeError as exc:
                        if attempt or "HTTP 403" not in str(exc):
                            raise
                        u = None
        elif storage_kind == "s3":
            adm_k = str(admin_s3_access_key or os.environ.get("MC_S3_ADMIN_KEY") or "").strip()
            adm_s = str(admin_s3_secret_key or os.environ.get("MC_S3_ADMIN_SECRET") or "").strip()
            del_cfg = dict(cfg)
            if adm_k and adm_s:
                del_cfg["cloud_s3_access_key"] = adm_k
                del_cfg["cloud_s3_secret_key"] = adm_s

            def _do_delete(bname: str) -> None:
                try:
                    s3_client.delete_object(_http_session(), del_cfg, bname)
                except RuntimeError as exc:
                    msg_e = str(exc)
                    if "HTTP 403" in msg_e or "AccessDenied" in msg_e:
                        raise RuntimeError(
                            "S3 delete denied (HTTP 403 / AccessDenied). If your shared key is Read+Write-only for friend safety, "
                            "pass --admin-key <KEY_ID> --admin-secret <SECRET> on the bucket owner's PC."
                        ) from exc
                    raise
        else:
            delete_sas = str(admin_sas_url or "").strip() or _mint_temp_delete_sas(read_sas)
            if not delete_sas:
                return False, "Cannot delete cloud blobs: Azure CLI (`az`) storage permissions unavailable on this host. Run 'mcserver cloud-cleanup' on the storage owner's machine.", summary

            def _do_delete(bname: str) -> None:
                _delete_blob(delete_sas, bname)

        # Delete stale manifests first so no client can resolve a partially deleted manifest
        if lease.lost_error:
            return False, f"Cleanup aborted: lost Cloud lease ({lease.lost_error}).", summary
        progress(65, f"Deleting {len(stale_manifests)} stale manifest(s)...")
        try:
            for bname in stale_manifests:
                if lease.lost_error:
                    return False, f"Cleanup aborted: lost Cloud lease ({lease.lost_error}).", summary
                _do_delete(bname)
        except Exception as exc:
            return False, f"Cloud cleanup failed while deleting stale manifests ({redact_cloud_secrets(exc)}). Safe to retry 'mcserver cloud-cleanup'.", summary

        progress(75, f"Deleting {len(orphaned_objects)} orphaned object(s) (~{summary['freed_mb']} MB)...")
        if orphaned_objects:
            done_del = 0
            last_pct = -1
            lock = threading.Lock()
            total_del = len(orphaned_objects)

            def _del_one(item: tuple[str, int]) -> None:
                nonlocal done_del, last_pct
                if lease.lost_error:
                    raise RuntimeError(f"lost Cloud lease ({lease.lost_error})")
                _do_delete(item[0])
                with lock:
                    done_del += 1
                    pct = 75 + int((done_del / total_del) * 23)
                    if pct != last_pct or done_del == total_del:
                        last_pct = pct
                        progress(pct, f"Deleted {done_del}/{total_del} orphaned object(s)...")

            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
                    futs = [pool.submit(_del_one, it) for it in orphaned_objects]
                    for fut in concurrent.futures.as_completed(futs):
                        fut.result()
            except Exception as exc:
                return False, f"Cloud cleanup failed while deleting orphaned objects ({redact_cloud_secrets(exc)}). Safe to retry 'mcserver cloud-cleanup'.", summary

        progress(100, f"Cloud cleanup complete: pruned {len(stale_manifests)} manifest(s), {len(orphaned_objects)} object(s) ({summary['freed_mb']} MB freed).")
        return True, (
            f"Cloud cleanup complete: pruned {len(stale_manifests)} old manifest(s) and "
            f"{len(orphaned_objects)} orphaned object(s) ({summary['freed_mb']} MB freed; {len(kept_blobs)} snapshot(s) kept)."
        ), summary
    finally:
        lease.close()


def push_server_to_cloud(
    cfg: dict[str, Any],
    *,
    backup_file: str = "",
    allow_empty: bool = False,
    allow_no_world: bool = False,
    expected_epoch: int | None = None,
    progress_cb: Callable[[int, str], None] | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    """Hash local server_dir, upload missing objects/<sha256>, upload manifest, mark DO synced."""
    if not cloud_configured(cfg):
        return False, "Cloud coordinator / storage not configured", {}

    def progress(pct: int, msg: str) -> None:
        if progress_cb:
            progress_cb(pct, msg)

    storage_kind = _cloud_storage_kind(cfg)
    sas_url = str(cfg.get("cloud_blob_sas_url") or "").strip()
    server_dir = Path(cfg["server_dir"]).expanduser().resolve()

    progress(5, "Building SHA-256 manifest of server files...")
    cache_path = manifest_stat_cache_path(cfg)
    prev_cached = load_manifest_cache(cache_path)
    try:
        manifest = build_manifest(
            server_dir,
            progress_cb=lambda p, m: progress(5 + int(p * 0.2), m),
            cached_manifest=prev_cached,
        )
    except Exception as exc:
        return False, f"Cannot build server manifest for Cloud push: {exc}", {}
    files_map = manifest.get("files") or {}
    if not allow_empty:
        if not files_map:
            return False, "Refusing to push an empty server directory to Cloud (0 synced files).", {}
        jar_name = str(cfg.get("server_jar") or "").strip()
        has_jar = bool(jar_name and jar_name in files_map)
        has_world = any(k.endswith("/level.dat") or k == "level.dat" for k in files_map)
        if not has_jar and not has_world:
            return (
                False,
                f"Refusing to push incomplete server directory to Cloud (missing '{jar_name or 'server.jar'}' and level.dat).",
                {},
            )
        if not allow_no_world and not has_world:
            prev_files = (prev_cached or {}).get("files") or {}
            prev_had_world = any(k.endswith("/level.dat") or k == "level.dat" for k in prev_files)
            if prev_had_world:
                return (
                    False,
                    "Refusing to push server directory without world data (level.dat missing after previously existing).",
                    {},
                )
            ok_cs, _, cstate = fetch_cloud_state(cfg)
            if ok_cs and str(cstate.get("manifest_sha256") or "").strip():
                return (
                    False,
                    "Refusing to push server directory without world data (level.dat missing while Cloud holds an active snapshot).",
                    {},
                )
    save_manifest_cache(cache_path, manifest)
    manifest_sha = manifest["manifest_sha256"]

    # Deduplicate by sha256 so identical files upload only once
    unique_blobs: dict[str, tuple[Path, int, str]] = {}
    for rel_posix, meta in manifest["files"].items():
        sha = str(meta["sha256"]).lower()
        sz = int(meta["size"])
        try:
            rel_p = validate_rel_posix(rel_posix)
        except ValueError as exc:
            return False, f"Invalid filename for Cloud push ('{rel_posix}'): {exc}", {}
        if sha not in unique_blobs:
            unique_blobs[sha] = (server_dir / rel_p, sz, rel_posix)

    lease = _CloudLeaseHeartbeat(
        cfg,
        phase="pushing",
        detail="Uploading server snapshot to Cloud",
        ttl_s=900,
    )
    ok_rsv, msg_rsv, st_rsv = lease.acquire()
    if not ok_rsv:
        return False, f"Refused cloud push: {msg_rsv}", st_rsv

    try:
        progress(28, "Checking which files are already synced in cloud...")
        obj_prefix = "objects/" if storage_kind == "presign" else _scoped_blob(cfg, "objects/")
        presign_backend = ""
        has_pref = bool(str(cfg.get("cloud_prefix") or "").strip().strip("/"))
        if storage_kind == "presign":
            try:
                presign_backend, raw_ps = _presign_list_objects(cfg, prefix="objects/")
            except Exception as exc:
                return False, f"Failed to list existing Cloud objects before push: {redact_cloud_secrets(exc)}", {}
            existing = {k: int(v.get("size", -1)) for k, v in raw_ps.items()}
        elif storage_kind == "s3":
            try:
                raw_s3 = s3_client.list_objects(_http_session(), cfg, prefix=obj_prefix)
            except Exception as exc:
                return False, f"Failed to list existing S3 objects before push: {exc}", {}
            existing = {k: int(v.get("size", -1)) for k, v in raw_s3.items()}
        else:
            prev_strict = getattr(_THREAD_LOCAL, "strict_list_errors", False)
            _THREAD_LOCAL.strict_list_errors = True
            try:
                existing = (
                    _list_existing_object_blobs(sas_url, prefix=obj_prefix)
                    if has_pref
                    else _list_existing_object_blobs(sas_url)
                )
            except Exception as exc:
                return False, f"Failed to list existing Cloud objects before push: {exc}", {}
            finally:
                _THREAD_LOCAL.strict_list_errors = prev_strict

        to_upload: list[tuple[str, Path, int, str]] = []
        upload_bytes = 0
        for sha, (fp, sz, rel_posix) in unique_blobs.items():
            bname = f"{obj_prefix}{sha}"
            if existing.get(bname) == sz:
                continue
            to_upload.append((sha, fp, sz, rel_posix))
            upload_bytes += sz

        presign_put_map: dict[str, tuple[str, dict[str, str]]] = {}
        if storage_kind == "presign" and to_upload:
            small_or_az = [f"{obj_prefix}{sha}" for sha, _fp, sz, _rel in to_upload if (presign_backend == "azure" or sz <= BLOCK_THRESHOLD_BYTES)]
            if small_or_az:
                try:
                    p_up = request_presigned_urls(cfg, [{"op": "put", "key": k} for k in small_or_az], expires_s=_MAX_PRESIGN_EXPIRES_S)
                    presign_backend = p_up["storage_type"] or presign_backend
                    presign_put_map = {
                        k: (p_up["urls"][i]["url"], dict(p_up["urls"][i].get("required_headers") or {}))
                        for i, k in enumerate(small_or_az)
                    }
                except Exception as exc:
                    return False, f"Cloud push authorization failed ({redact_cloud_secrets(exc)}).", {}

        total_up = max(1, upload_bytes)
        done_bytes = 0
        done_count = 0
        last_reported_pct = -1
        lock = threading.Lock()
        progress(
            35,
            f"Uploading {len(to_upload)} changed/new object(s) ({round(upload_bytes / (1024 * 1024), 2)} MB), "
            f"{len(unique_blobs) - len(to_upload)} already in cloud...",
        )

        def _upload_one(item: tuple[str, Path, int, str]) -> None:
            nonlocal done_bytes, done_count, last_reported_pct
            sha, fp, sz, rel_posix = item
            if lease.lost_error:
                raise RuntimeError(f"lost upload lease ({lease.lost_error})")
            bname = f"{obj_prefix}{sha}"
            try:
                if storage_kind == "presign":
                    for up_attempt in range(2):
                        try:
                            if presign_backend == "azure":
                                with lock:
                                    cached_put = presign_put_map.get(bname)
                                if cached_put is not None:
                                    u_put, req_hdrs = cached_put
                                else:
                                    pu_res = request_presigned_urls(cfg, [{"op": "put", "key": bname}], expires_s=_MAX_PRESIGN_EXPIRES_S)["urls"][0]
                                    u_put, req_hdrs = pu_res["url"], dict(pu_res.get("required_headers") or {})
                                _upload_blob_file("", bname, fp, sz, expected_sha256=sha, direct_url=u_put, extra_headers=req_hdrs)
                            elif sz <= BLOCK_THRESHOLD_BYTES:
                                with lock:
                                    cached_put = presign_put_map.get(bname)
                                if cached_put is not None:
                                    u_put, req_hdrs = cached_put
                                else:
                                    pu_res = request_presigned_urls(cfg, [{"op": "put", "key": bname}], expires_s=_MAX_PRESIGN_EXPIRES_S)["urls"][0]
                                    u_put, req_hdrs = pu_res["url"], dict(pu_res.get("required_headers") or {})
                                s3_client.upload_file(_http_session(), cfg, bname, fp, sz, expected_sha256=sha, presigned_url=u_put, extra_headers=req_hdrs)
                            else:
                                s3_client.upload_file(_http_session(), cfg, bname, fp, sz, expected_sha256=sha, sign_fn=_make_presign_s3_signer(cfg))
                            break
                        except Exception as up_exc:
                            msg_l = str(up_exc).lower()
                            is_expired_403 = ("http 403" in msg_l or " 403" in msg_l or "(403)" in msg_l or "status 403" in msg_l or "403 " in msg_l)
                            if is_expired_403 and up_attempt == 0 and (presign_backend == "azure" or sz <= BLOCK_THRESHOLD_BYTES):
                                with lock:
                                    presign_put_map.pop(bname, None)
                                continue
                            raise
                elif storage_kind == "s3":
                    s3_client.upload_file(_http_session(), cfg, bname, fp, sz, expected_sha256=sha, extra_headers={"If-None-Match": "*"})
                else:
                    _upload_blob_file(sas_url, bname, fp, sz, expected_sha256=sha, extra_headers={"If-None-Match": "*"})
            except Exception as exc:
                raise RuntimeError(f"Failed uploading '{rel_posix}': {redact_cloud_secrets(exc)}") from exc
            with lock:
                done_bytes += sz
                done_count += 1
                pct = 35 + int((done_bytes / total_up) * 52)
                if pct != last_reported_pct or done_count == len(to_upload):
                    last_reported_pct = pct
                    progress(
                        pct,
                        f"Uploaded {done_count}/{len(to_upload)} files "
                        f"({round(done_bytes / (1024 * 1024), 1)}/{round(upload_bytes / (1024 * 1024), 1)} MB)...",
                    )

        if to_upload:
            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
                    futs = [pool.submit(_upload_one, it) for it in to_upload]
                    for fut in concurrent.futures.as_completed(futs):
                        fut.result()
            except Exception as exc:
                return False, f"Cloud upload failed ({redact_cloud_secrets(exc)}). Local files untouched; retry 'mcserver sync-push'.", {}

        if lease.lost_error:
            return False, f"Cloud push aborted: lost upload lease ({lease.lost_error}).", {}

        progress(90, "Uploading verified manifest to cloud...")
        manifest_bytes = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
        manifest_key = f"manifests/{manifest_sha}.json" if storage_kind == "presign" else _scoped_blob(cfg, f"manifests/{manifest_sha}.json")
        try:
            if storage_kind == "presign":
                p_man = request_presigned_urls(cfg, [{"op": "put", "key": manifest_key}], expires_s=_MAX_PRESIGN_EXPIRES_S)
                presign_backend = p_man["storage_type"] or presign_backend
                m_put_url = p_man["urls"][0]["url"]
                m_req_hdrs = dict(p_man["urls"][0].get("required_headers") or {})
                if presign_backend == "azure":
                    _upload_blob_bytes("", manifest_key, manifest_bytes, content_type="application/json", direct_url=m_put_url, extra_headers=m_req_hdrs)
                else:
                    s3_client.upload_bytes(_http_session(), cfg, manifest_key, manifest_bytes, content_type="application/json", presigned_url=m_put_url, extra_headers=m_req_hdrs)
            elif storage_kind == "s3":
                s3_client.upload_bytes(_http_session(), cfg, manifest_key, manifest_bytes, content_type="application/json", extra_headers={"If-None-Match": "*"})
            else:
                _upload_blob_bytes(sas_url, manifest_key, manifest_bytes, content_type="application/json", extra_headers={"If-None-Match": "*"})
        except Exception as exc:
            err_txt = str(exc)
            if "HTTP 412" in err_txt or "HTTP 409" in err_txt:
                conflict_code = "HTTP 409" if "HTTP 409" in err_txt else "HTTP 412"
                # Idempotent retry: accept existing manifest ONLY if its content hash matches manifest_sha exactly.
                # S3 returns 412 PreconditionFailed; Azure Blob returns 409 BlobAlreadyExists.
                try:
                    sess_chk = _http_session() or requests
                    if storage_kind == "presign":
                        g_url = request_presigned_urls(cfg, [{"op": "get", "key": manifest_key}], expires_s=_MAX_PRESIGN_EXPIRES_S)["urls"][0]["url"]
                        r_ex = sess_chk.get(g_url, timeout=30.0, allow_redirects=False)
                    elif storage_kind == "s3":
                        r_ex = s3_client.get_object_response(sess_chk, cfg, manifest_key, timeout=30.0)
                    else:
                        r_ex = sess_chk.get(_blob_url(sas_url, manifest_key), headers={"x-ms-version": AZURE_API_VERSION}, timeout=30.0, allow_redirects=False)
                    ex_m = r_ex.json() if r_ex.status_code == 200 else None
                    if not (isinstance(ex_m, dict) and verify_manifest_digest(ex_m) and str(ex_m.get("manifest_sha256") or "").lower() == manifest_sha):
                        return False, f"Cloud manifest already exists with mismatched/unreadable content ({conflict_code}).", {}
                except Exception as exc_v:
                    return False, f"Cloud manifest verification after {conflict_code} failed ({redact_cloud_secrets(exc_v)}).", {}
            else:
                return False, f"Cloud manifest upload failed ({redact_cloud_secrets(exc)}). Retry 'mcserver sync-push'.", {}

        progress(95, "Updating Cloudflare Durable Object lock state...")
        ok_m, msg_m, state = mark_cloud_synced(
            cfg,
            manifest_sha256=manifest_sha,
            backup_file=backup_file,
            expected_epoch=expected_epoch,
        )
        if not ok_m:
            return False, f"Cloud manifest uploaded, but DO mark-synced failed: {msg_m}", state

        progress(100, f"Cloud sync complete ({len(to_upload)} uploaded, {len(unique_blobs) - len(to_upload)} skipped)")
        return True, f"Cloud sync complete ({len(to_upload)} uploaded, {len(unique_blobs) - len(to_upload)} cached)", state
    finally:
        lease.close()


def pull_server_from_cloud(
    cfg: dict[str, Any],
    *,
    manifest_sha256: str,
    progress_cb: Callable[[int, str], None] | None = None,
    backup_mode: str | None = None,
) -> tuple[bool, str]:
    """Download manifest & changed/missing objects from Azure Blob, verify SHA-256, apply atomically."""
    if not cloud_configured(cfg):
        return False, "Cloud storage not configured"
    if requests is None:
        return False, "requests missing"

    def progress(pct: int, msg: str) -> None:
        if progress_cb:
            progress_cb(pct, msg)

    storage_kind = _cloud_storage_kind(cfg)
    sas_url = str(cfg.get("cloud_blob_sas_url") or "").strip()
    server_dir = Path(cfg["server_dir"]).expanduser().resolve()
    server_dir.mkdir(parents=True, exist_ok=True)

    manifest_sha256 = str(manifest_sha256 or "").lower().strip()
    if not _HEX64_RE.match(manifest_sha256):
        return False, "Invalid cloud manifest SHA-256"
    progress(10, "Downloading cloud manifest...")
    manifest_key = f"manifests/{manifest_sha256}.json" if storage_kind == "presign" else _scoped_blob(cfg, f"manifests/{manifest_sha256}.json")
    manifest = None
    sess_m = _http_session() or requests
    presign_m_url = ""
    if storage_kind == "presign":
        try:
            pm = request_presigned_urls(cfg, [{"op": "get", "key": manifest_key}], expires_s=_MAX_PRESIGN_EXPIRES_S)
            presign_m_url = pm["urls"][0]["url"]
        except Exception as exc:
            return False, f"Cloud manifest authorization failed: {redact_cloud_secrets(exc)}"
    for attempt in range(3):
        try:
            if storage_kind == "presign":
                r_m = sess_m.get(presign_m_url, timeout=30.0, allow_redirects=False)
            elif storage_kind == "s3":
                r_m = s3_client.get_object_response(sess_m, cfg, manifest_key, timeout=30.0)
            else:
                m_url = _blob_url(sas_url, manifest_key)
                r_m = sess_m.get(m_url, headers={"x-ms-version": AZURE_API_VERSION}, timeout=30.0, allow_redirects=False)
            if r_m.status_code == 200:
                manifest = r_m.json()
                break
            if r_m.status_code not in _TRANSIENT_HTTP_STATUSES or attempt == 2:
                return False, f"Could not download cloud manifest {manifest_sha256} (HTTP {r_m.status_code})"
        except Exception as exc:
            if attempt == 2:
                return False, f"Cloud manifest download failed: {_short_network_error(exc)}. Check your internet connection and retry."
        time.sleep(0.4 * (attempt + 1))
    if not verify_manifest_digest(manifest) or str(manifest.get("manifest_sha256") or "").lower() != str(manifest_sha256 or "").lower():
        return False, "Cloud manifest checksum mismatch!"

    ok_rec, msg_rec = recover_incomplete_sync_rollbacks(server_dir)
    if not ok_rec:
        return False, msg_rec
    if msg_rec:
        progress(18, msg_rec)

    progress(20, "Computing incremental local delta...")
    try:
        plan = compute_sync_plan(manifest, server_dir, cached_manifest=load_manifest_cache(manifest_stat_cache_path(cfg)))
    except Exception as exc:
        return False, f"Cannot plan cloud sync for {server_dir}: {exc}"
    to_dl = plan["to_download"]
    if not to_dl and not plan["to_delete"] and not plan.get("to_rename"):
        record_applied_manifest_cache(server_dir, manifest_stat_cache_path(cfg), manifest)
        progress(100, "Local server already matches cloud manifest.")
        return True, "Local server already up-to-date with cloud."

    transfer_id = f"cloud-{manifest_sha256[:12]}"
    stage_root = staging_dir_for(server_dir, transfer_id)
    stage_root.mkdir(parents=True, exist_ok=True)

    total_bytes = max(1, int(plan["download_bytes"]))
    done_bytes = 0
    done_count = 0
    last_reported_pct = -1
    lock = threading.Lock()
    progress(
        25,
        f"Downloading {len(to_dl)} file(s) from cloud ({round(plan['download_bytes'] / (1024 * 1024), 2)} MB), "
        f"{len(plan['unchanged'])} unchanged...",
    )

    presign_dl_urls: dict[str, str] = {}

    def _dl_one(item: dict[str, Any]) -> None:
        nonlocal done_bytes, done_count, last_reported_pct
        rel_posix = item["path"]
        sz = int(item["size"])
        sha = str(item["sha256"]).lower()
        sess = _http_session()
        if not stage_has_verified_file(stage_root, rel_posix, sz, sha):
            obj_key = f"objects/{sha}" if storage_kind == "presign" else _scoped_blob(cfg, f"objects/{sha}")
            for attempt in range(3):
                try:
                    if storage_kind == "presign":
                        with lock:
                            dl_u = presign_dl_urls.get(obj_key)
                        if not dl_u:
                            dl_u = request_presigned_urls(cfg, [{"op": "get", "key": obj_key}], expires_s=_MAX_PRESIGN_EXPIRES_S)["urls"][0]["url"]
                        cm = sess.get(dl_u, stream=True, timeout=300.0, allow_redirects=False)
                    elif storage_kind == "s3":
                        cm = s3_client.get_object_response(sess, cfg, obj_key, stream=True, timeout=300.0)
                    else:
                        b_url = _blob_url(sas_url, obj_key)
                        cm = sess.get(b_url, headers={"x-ms-version": AZURE_API_VERSION}, stream=True, timeout=300.0, allow_redirects=False)
                    with cm as r:
                        if r.status_code != 200:
                            if r.status_code == 403 and storage_kind == "presign" and attempt < 2:
                                with lock:
                                    presign_dl_urls.pop(obj_key, None)
                                time.sleep(0.2 * (attempt + 1))
                                continue
                            if r.status_code not in _TRANSIENT_HTTP_STATUSES or attempt == 2:
                                raise RuntimeError(f"Failed downloading {rel_posix} (HTTP {r.status_code})")
                        else:
                            write_staged_file_from_stream(
                                stage_root,
                                rel_posix,
                                sz,
                                sha,
                                r.iter_content(chunk_size=1024 * 256),
                            )
                            break
                except Exception as exc:
                    if isinstance(exc, RuntimeError) and f"Failed downloading {rel_posix}" in str(exc):
                        raise
                    if attempt == 2:
                        raise
                time.sleep(0.4 * (attempt + 1))
        with lock:
            done_bytes += sz
            done_count += 1
            pct = 25 + int((done_bytes / total_bytes) * 60)
            if pct != last_reported_pct or done_count == len(to_dl):
                last_reported_pct = pct
                progress(
                    pct,
                    f"Downloaded {done_count}/{len(to_dl)} files "
                    f"({round(done_bytes / (1024 * 1024), 1)}/{round(plan['download_bytes'] / (1024 * 1024), 1)} MB)...",
                )

    if to_dl:
        try:
            if storage_kind == "presign":
                with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
                    for start in range(0, len(to_dl), _PRESIGN_BATCH_SIZE):
                        batch = to_dl[start : start + _PRESIGN_BATCH_SIZE]
                        batch_keys = list(dict.fromkeys(f"objects/{str(it['sha256']).lower()}" for it in batch))
                        p_dl = request_presigned_urls(cfg, [{"op": "get", "key": k} for k in batch_keys], expires_s=_MAX_PRESIGN_EXPIRES_S)
                        presign_dl_urls.update({batch_keys[i]: p_dl["urls"][i]["url"] for i in range(len(batch_keys))})
                        futs = [pool.submit(_dl_one, it) for it in batch]
                        for fut in concurrent.futures.as_completed(futs):
                            fut.result()
            else:
                with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
                    futs = [pool.submit(_dl_one, it) for it in to_dl]
                    for fut in concurrent.futures.as_completed(futs):
                        fut.result()
        except Exception as exc:
            return False, f"Cloud download failed: {_short_network_error(exc)}. Local files were untouched; check your internet connection and retry."

    try:
        from utils import backup_manager
        backup_manager.run_pre_sync_backup(
            cfg,
            server_dir,
            plan,
            transfer_id=transfer_id,
            backup_mode=backup_mode,
            progress_cb=lambda p, m: progress(85 + int(p * 0.05), m),
        )
    except Exception as e:
        return False, f"Pre-sync safety backup failed (local files untouched): {e}"

    progress(90, "Applying update & verifying files...")
    ok_apply, apply_msg = apply_staged_sync(
        server_dir,
        transfer_id,
        manifest,
        plan,
        progress_cb=lambda p, m: progress(90 + int(p * 0.09), m),
    )
    if not ok_apply:
        return False, apply_msg
    record_applied_manifest_cache(server_dir, manifest_stat_cache_path(cfg), manifest)
    progress(100, apply_msg)
    return True, apply_msg
