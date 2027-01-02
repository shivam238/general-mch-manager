"""Lightweight headless passmyworld-cli peer & local runner agent."""
from __future__ import annotations

import os
import signal
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from socketserver import ThreadingMixIn

_REPO_ROOT_STR = str(Path(__file__).resolve().parent)
if _REPO_ROOT_STR not in sys.path:
    sys.path.insert(0, _REPO_ROOT_STR)

from utils.cluster_api import (
    InvalidContentLengthError,
    OfflineAutoSyncWatcher,
    PayloadTooLargeError,
    _read_raw_body,
    _require_local_auth,
    _send_json,
    handle_cluster_get,
    handle_cluster_post,
    win_providers,
)
from utils.cluster_state import (
    _slugify_profile,
    DEFAULT_CLUSTER_ID,
    get_cluster_state_dir,
    get_or_create_local_token,
    load_cluster_config,
    load_ownership,
)
from utils.server_controller import ServerController
from utils.shutdown_guard import ShutdownInhibitor, graceful_stop_and_sync
from utils.wake_proxy import IdleAutoStopWatcher, WakeProxyManager

mc_agent_server = ServerController()
mc_wake_proxy = WakeProxyManager(mc_agent_server)
mc_idle_watcher = IdleAutoStopWatcher(mc_agent_server)
_shutdown_sync_lock = threading.Lock()


def _run_shutdown_sync_once(*, wait: bool = False, stop_evt: threading.Event | None = None) -> None:
    if stop_evt is not None:
        stop_evt.set()
    if not _shutdown_sync_lock.acquire(blocking=wait):
        return
    op_locked = False
    try:
        from utils.cluster_api import _local_op_lock
        op_locked = _local_op_lock.acquire(timeout=5.0)
    except Exception:
        op_locked = False
    try:
        if mc_agent_server.is_running():
            graceful_stop_and_sync(mc_agent_server, providers_stop=win_providers.stop_all)
        else:
            preserve_paused = False
            try:
                own_sd = load_ownership(load_cluster_config())
                preserve_paused = str(own_sd.get("mc_state") or "") == "paused"
            except Exception:
                preserve_paused = True
            if not preserve_paused:
                win_providers.stop_all()
    finally:
        if op_locked:
            try:
                from utils.cluster_api import _local_op_lock
                _local_op_lock.release()
            except Exception:
                pass
        mc_shutdown_guard.release()
        _shutdown_sync_lock.release()


mc_shutdown_guard = ShutdownInhibitor(on_shutdown=_run_shutdown_sync_once)


class AgentHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    # Windows SO_REUSEADDR allows two processes to bind the same active port simultaneously.
    allow_reuse_address = (os.name != "nt")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._inflight_lock = threading.Lock()
        self._inflight_count = 0
        self._inflight_idle = threading.Event()
        self._inflight_idle.set()
        self.stop_evt = threading.Event()
        self.shutting_down = threading.Event()

    def request_shutdown(self) -> bool:
        if self.shutting_down.is_set():
            return False
        self.shutting_down.set()
        self.stop_evt.set()
        threading.Thread(target=self.shutdown, name="pmw-agent-shutdown", daemon=True).start()
        return True

    def begin_request(self) -> bool:
        with self._inflight_lock:
            if self.shutting_down.is_set():
                return False
            self._inflight_count += 1
            self._inflight_idle.clear()
            return True

    def end_request(self) -> None:
        with self._inflight_lock:
            self._inflight_count = max(0, self._inflight_count - 1)
            if self._inflight_count == 0:
                self._inflight_idle.set()

    def wait_inflight(self, timeout: float = 3.0) -> bool:
        return self._inflight_idle.wait(timeout=max(0.1, float(timeout)))


class AgentHandler(BaseHTTPRequestHandler):
    timeout = 30

    def log_message(self, format, *args):
        return

    def do_GET(self):
        srv_obj = getattr(self, "server", None)
        if srv_obj is not None and hasattr(srv_obj, "begin_request"):
            if not srv_obj.begin_request():
                _send_json(self, {"ok": False, "msg": "Agent is shutting down"}, code=503)
                return
        try:
            if handle_cluster_get(self, self.path, mc_agent_server, wake_proxy=mc_wake_proxy, idle_watcher=mc_idle_watcher):
                return
            self.send_response(404)
            self.end_headers()
        finally:
            if srv_obj is not None and hasattr(srv_obj, "end_request"):
                srv_obj.end_request()

    def do_POST(self):
        srv_obj = getattr(self, "server", None)
        if self.path.split("?", 1)[0] == "/v1/local/agent-shutdown":
            if not _require_local_auth(self):
                return
            try:
                _read_raw_body(self)
            except PayloadTooLargeError as exc:
                _send_json(self, {"ok": False, "msg": str(exc)}, code=413)
                return
            except InvalidContentLengthError as exc:
                _send_json(self, {"ok": False, "msg": str(exc)}, code=400)
                return
            from utils.cluster_api import _local_op_lock
            if not _local_op_lock.acquire(blocking=False):
                _send_json(self, {"ok": False, "msg": "Another local operation is in progress"}, code=409)
                return
            try:
                _sd_evt = getattr(srv_obj, "shutting_down", None)
                if isinstance(_sd_evt, threading.Event) and _sd_evt.is_set():
                    _send_json(self, {"ok": False, "msg": "Agent is already shutting down"}, code=503)
                    return
                if mc_agent_server.is_running():
                    _send_json(self, {"ok": False, "msg": "Minecraft is still running"}, code=409)
                    return
                try:
                    own_chk = load_ownership(load_cluster_config())
                    if str(own_chk.get("mc_state") or "") == "paused":
                        _send_json(self, {"ok": False, "msg": "Server is paused with providers active. Run 'mcserver off' first."}, code=409)
                        return
                except Exception:
                    pass
                if isinstance(srv_obj, AgentHTTPServer):
                    _send_json(self, {"ok": True, "msg": "Shutting down idle agent"})
                    srv_obj.request_shutdown()
                else:
                    _send_json(self, {"ok": True, "msg": "Shutting down idle agent"})
                    threading.Thread(target=self.server.shutdown, daemon=True).start()
            finally:
                _local_op_lock.release()
            return
        if srv_obj is not None and hasattr(srv_obj, "begin_request"):
            if not srv_obj.begin_request():
                _send_json(self, {"ok": False, "msg": "Agent is shutting down"}, code=503)
                return
        try:
            if handle_cluster_post(self, self.path, mc_agent_server, wake_proxy=mc_wake_proxy, idle_watcher=mc_idle_watcher):
                return
            self.send_response(404)
            self.end_headers()
        finally:
            if srv_obj is not None and hasattr(srv_obj, "end_request"):
                srv_obj.end_request()


def run_agent(bind_host: str | None = None, port: int | None = None) -> None:
    pinned_path = get_cluster_state_dir().resolve()
    pinned_dir = str(pinned_path)
    os.environ.pop("MC_SERVER_PROFILE", None)
    if pinned_path.parent.name == "profiles":
        os.environ["MC_BASE_STATE_DIR"] = str(pinned_path.parent.parent)
        os.environ["MC_AGENT_PINNED_PROFILE"] = pinned_path.name
        os.environ.pop("MC_CLUSTER_STATE_DIR", None)
    else:
        os.environ["MC_CLUSTER_STATE_DIR"] = pinned_dir
    get_or_create_local_token()
    cfg = load_cluster_config()
    if pinned_path.parent.name != "profiles":
        os.environ["MC_AGENT_PINNED_PROFILE"] = _slugify_profile(
            str(cfg.get("profile_name") or cfg.get("cluster_id") or DEFAULT_CLUSTER_ID)
        )
    host = bind_host or os.environ.get("MC_AGENT_BIND", "0.0.0.0")
    raw_port = port or os.environ.get("MC_AGENT_PORT") or cfg.get("agent_port") or 7842
    try:
        listen_port = int(raw_port)
        if not (1 <= listen_port <= 65535):
            raise ValueError("out of range")
    except (TypeError, ValueError):
        print(f"[mc-agent] [WARN] Invalid agent port {raw_port!r}; falling back to 7842", flush=True)
        listen_port = 7842
    srv = AgentHTTPServer((host, listen_port), AgentHandler)

    shutting_down = srv.shutting_down
    stop_evt = srv.stop_evt

    def _shutdown(_signum, _frame):
        # Avoid calling lock-acquiring stop() directly inside the signal handler (deadlock risk).
        srv.request_shutdown()

    for sig in ("SIGINT", "SIGTERM"):
        if hasattr(signal, sig):
            signal.signal(getattr(signal, sig), _shutdown)
    try:
        poll_s = max(0.2, float(os.environ.get("MC_AUTO_SYNC_INTERVAL") or 30.0))
    except (TypeError, ValueError):
        poll_s = 30.0
    watcher = OfflineAutoSyncWatcher(mc_agent_server)

    def _auto_sync_loop() -> None:
        while not stop_evt.wait(poll_s):
            try:
                watcher.step()
            except Exception:
                pass

    sync_thread = threading.Thread(target=_auto_sync_loop, daemon=True)
    sync_thread.start()

    try:
        wake_poll_s = max(0.5, float(os.environ.get("MC_WAKE_POLL_INTERVAL") or 5.0))
    except (TypeError, ValueError):
        wake_poll_s = 5.0

    def _wake_loop() -> None:
        while not stop_evt.is_set():
            try:
                mc_wake_proxy.sync()
                if stop_evt.is_set():
                    break
                cur_cfg = load_cluster_config()
                guard_on = bool(cur_cfg.get("shutdown_guard_enabled", True))
                if not stop_evt.is_set():
                    mc_shutdown_guard.sync(guard_on and mc_agent_server.is_running())
            except Exception:
                pass
            if stop_evt.wait(wake_poll_s):
                break

    wake_thread = threading.Thread(target=_wake_loop, name="pmw-wake-sync", daemon=True)
    wake_thread.start()

    try:
        idle_poll_s = max(1.0, float(os.environ.get("MC_IDLE_POLL_INTERVAL") or 30.0))
    except (TypeError, ValueError):
        idle_poll_s = 30.0

    def _idle_loop() -> None:
        while not stop_evt.wait(idle_poll_s):
            try:
                mc_idle_watcher.step()
            except Exception:
                pass

    idle_thread = threading.Thread(target=_idle_loop, name="pmw-idle-stop", daemon=True)
    idle_thread.start()

    print(f"[mc-agent] Listening on {host}:{listen_port} (node_id={cfg.get('node_id', 'unknown')})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        shutting_down.set()
        stop_evt.set()
        srv.wait_inflight(timeout=10.0)
        for bg_th in (wake_thread, sync_thread, idle_thread):
            bg_th.join(timeout=2.5)
        mc_wake_proxy.stop()
        _run_shutdown_sync_once(wait=True, stop_evt=stop_evt)
        srv.server_close()


if __name__ == "__main__":
    run_agent()
