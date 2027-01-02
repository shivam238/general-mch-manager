"""Best-effort OS shutdown/sleep guard for active PassMyWorld hosting sessions.

While Minecraft is running or an active save/sync operation is in progress:

- **Linux:** holds a ``systemd-inhibit`` lock (``--mode=block``, falling back to
  ``--mode=delay`` if polkit denies blocking) so shutdown/sleep warns instead of
  cutting off a live world mid-save or mid-sync.
- **Windows:** registers a hidden top-level message window with
  ``ShutdownBlockReasonCreate`` and triggers graceful stop/sync on
  ``WM_QUERYENDSESSION``.
- **Idle:** when Minecraft is stopped and no operation is active, **no** lock is
  held so normal OS shutdown/sleep is never delayed.

Hard limits: no software can prevent a forced power-off, dead battery, kernel
panic, or a user choosing "Shut down anyway".
"""
from __future__ import annotations

import os
import shutil
import subprocess
import threading
import time
from typing import Any, Callable


DEFAULT_INHIBIT_REASON = "PassMyWorld is saving/hosting your Minecraft world — run 'mcserver off' first"


class _WindowsShutdownWindow:
    """Minimal hidden top-level window holding ShutdownBlockReasonCreate on Windows."""

    def __init__(self, on_shutdown: Callable[[], None] | None = None) -> None:
        self._on_shutdown = on_shutdown
        self._lock = threading.Lock()
        self._hwnd: int = 0
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._reason = ""
        self._active = False

    def acquire(self, reason: str) -> bool:
        if os.name != "nt":
            return False
        with self._lock:
            self._reason = str(reason or DEFAULT_INHIBIT_REASON)[:200]
            if self._active and self._hwnd:
                self._update_reason_best_effort(self._hwnd, self._reason)
                return True
        self._ready.clear()
        t = threading.Thread(target=self._run_pump, name="pmw-win-shutdown-guard", daemon=True)
        self._thread = t
        t.start()
        self._ready.wait(timeout=2.0)
        with self._lock:
            return self._active

    def release(self) -> None:
        if os.name != "nt":
            return
        with self._lock:
            hwnd = self._hwnd
            self._active = False
        if hwnd:
            try:
                import ctypes
                from ctypes import wintypes
                user32 = ctypes.windll.user32
                user32.ShutdownBlockReasonDestroy.argtypes = [wintypes.HWND]
                user32.ShutdownBlockReasonDestroy.restype = wintypes.BOOL
                user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
                user32.PostMessageW.restype = wintypes.BOOL
                user32.ShutdownBlockReasonDestroy(hwnd)
                user32.PostMessageW(hwnd, 0x0010, 0, 0)  # WM_CLOSE
            except Exception:
                pass
        with self._lock:
            self._hwnd = 0

    @staticmethod
    def _update_reason_best_effort(hwnd: int, reason: str) -> None:
        try:
            import ctypes
            from ctypes import wintypes
            user32 = ctypes.windll.user32
            user32.ShutdownBlockReasonCreate.argtypes = [wintypes.HWND, wintypes.LPCWSTR]
            user32.ShutdownBlockReasonCreate.restype = wintypes.BOOL
            user32.ShutdownBlockReasonCreate(hwnd, reason)
        except Exception:
            pass

    def _run_pump(self) -> None:
        try:
            import ctypes
            from ctypes import wintypes

            user32 = ctypes.windll.user32
            kernel32 = ctypes.windll.kernel32
            user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
            user32.DefWindowProcW.restype = ctypes.c_ssize_t
            kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
            kernel32.GetModuleHandleW.restype = wintypes.HMODULE
            user32.CreateWindowExW.argtypes = [
                wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
            ]
            user32.CreateWindowExW.restype = wintypes.HWND
            user32.ShutdownBlockReasonCreate.argtypes = [wintypes.HWND, wintypes.LPCWSTR]
            user32.ShutdownBlockReasonCreate.restype = wintypes.BOOL
            user32.ShutdownBlockReasonDestroy.argtypes = [wintypes.HWND]
            user32.ShutdownBlockReasonDestroy.restype = wintypes.BOOL
            user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
            user32.PostMessageW.restype = wintypes.BOOL
            user32.PostQuitMessage.argtypes = [ctypes.c_int]
            user32.PostQuitMessage.restype = None
            user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
            user32.GetMessageW.restype = wintypes.BOOL
            user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
            user32.TranslateMessage.restype = wintypes.BOOL
            user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
            user32.DispatchMessageW.restype = ctypes.c_ssize_t

            WM_QUERYENDSESSION = 0x0011
            WM_DESTROY = 0x0002
            WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

            def _wndproc(hwnd, msg, wparam, lparam):
                if msg == WM_QUERYENDSESSION:
                    if self._on_shutdown is not None:
                        threading.Thread(target=self._on_shutdown, name="pmw-shutdown-sync", daemon=True).start()
                    with self._lock:
                        still_active = self._active
                    return 0 if still_active else 1
                if msg == WM_DESTROY:
                    user32.PostQuitMessage(0)
                    return 0
                return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

            wndproc_cb = WNDPROC(_wndproc)
            hinst = kernel32.GetModuleHandleW(None)
            cls_name = f"PassMyWorldShutdownGuard_{os.getpid()}_{int(time.time() * 1000)}"

            class WNDCLASSW(ctypes.Structure):
                _fields_ = [
                    ("style", wintypes.UINT),
                    ("lpfnWndProc", WNDPROC),
                    ("cbClsExtra", ctypes.c_int),
                    ("cbWndExtra", ctypes.c_int),
                    ("hInstance", wintypes.HINSTANCE),
                    ("hIcon", wintypes.HICON),
                    ("hCursor", wintypes.HANDLE),
                    ("hbrBackground", wintypes.HBRUSH),
                    ("lpszMenuName", wintypes.LPCWSTR),
                    ("lpszClassName", wintypes.LPCWSTR),
                ]

            user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
            user32.RegisterClassW.restype = wintypes.ATOM

            wc = WNDCLASSW()
            wc.lpfnWndProc = wndproc_cb
            wc.hInstance = hinst
            wc.lpszClassName = cls_name
            user32.RegisterClassW(ctypes.byref(wc))

            # Must be a top-level window (not HWND_MESSAGE) for ShutdownBlockReasonCreate.
            hwnd = user32.CreateWindowExW(0, cls_name, "PassMyWorld", 0, 0, 0, 0, 0, None, None, hinst, None)
            if not hwnd:
                self._ready.set()
                return
            with self._lock:
                self._hwnd = int(hwnd)
                self._active = True
                reason = self._reason
            user32.ShutdownBlockReasonCreate(hwnd, reason)
            self._ready.set()

            msg = wintypes.MSG()
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        except Exception:
            with self._lock:
                self._active = False
                self._hwnd = 0
            self._ready.set()


class ShutdownInhibitor:
    """Holds a best-effort OS shutdown/sleep inhibitor only while hosting/saving."""

    def __init__(
        self,
        *,
        on_shutdown: Callable[[], None] | None = None,
        platform_name: str | None = None,
        inhibit_bin: str | None = None,
        popen_fn: Callable[..., Any] | None = None,
    ) -> None:
        self._on_shutdown = on_shutdown
        self._platform = platform_name if platform_name is not None else ("windows" if os.name == "nt" else "linux")
        self._inhibit_bin = inhibit_bin
        self._popen_fn = popen_fn or subprocess.Popen
        self._lock = threading.Lock()
        self._proc: Any = None
        self._mode: str = ""
        self._reason: str = ""
        self._win_guard: _WindowsShutdownWindow | None = None

    def is_active(self) -> bool:
        with self._lock:
            if self._platform == "windows":
                return bool(self._win_guard is not None and self._win_guard._active)
            if self._proc is None:
                return False
            return self._proc.poll() is None

    def status(self) -> dict[str, Any]:
        with self._lock:
            active = (
                bool(self._win_guard is not None and self._win_guard._active)
                if self._platform == "windows"
                else (self._proc is not None and self._proc.poll() is None)
            )
            return {
                "active": active,
                "mode": self._mode if active else "",
                "reason": self._reason if active else "",
            }

    def acquire(self, reason: str = DEFAULT_INHIBIT_REASON) -> bool:
        clean_reason = str(reason or DEFAULT_INHIBIT_REASON).strip()[:200]
        if self._platform == "windows":
            with self._lock:
                if self._win_guard is None:
                    self._win_guard = _WindowsShutdownWindow(on_shutdown=self._on_shutdown)
                guard = self._win_guard
            ok = guard.acquire(clean_reason)
            with self._lock:
                self._mode = "win_block" if ok else ""
                self._reason = clean_reason if ok else ""
            return ok

        inhibit = self._inhibit_bin if self._inhibit_bin is not None else shutil.which("systemd-inhibit")
        if not inhibit:
            return False

        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return True
            self._proc = None
            my_pid = os.getpid()
            for mode in ("block", "delay"):
                cmd = [
                    inhibit,
                    "--what=shutdown:sleep",
                    "--who=PassMyWorld",
                    f"--why={clean_reason}",
                    f"--mode={mode}",
                    "sh",
                    "-c",
                    f"while kill -0 {my_pid} 2>/dev/null; do sleep 5; done",
                ]
                try:
                    proc = self._popen_fn(
                        cmd,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        close_fds=True,
                    )
                except Exception:
                    continue
                time.sleep(0.05)
                if proc.poll() is None:
                    self._proc = proc
                    self._mode = mode
                    self._reason = clean_reason
                    return True
            self._mode = ""
            self._reason = ""
            return False

    def release(self) -> None:
        with self._lock:
            proc = self._proc
            self._proc = None
            self._mode = ""
            self._reason = ""
            win_guard = self._win_guard
        if win_guard is not None:
            try:
                win_guard.release()
            except Exception:
                pass
        if proc is not None:
            try:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=2.0)
                    except Exception:
                        proc.kill()
                        try:
                            proc.wait(timeout=1.0)
                        except Exception:
                            pass
            except Exception:
                pass

    def sync(self, should_hold: bool, reason: str = DEFAULT_INHIBIT_REASON) -> bool:
        if should_hold:
            return self.acquire(reason)
        self.release()
        return False


def graceful_stop_and_sync(
    mc_server: Any,
    *,
    cfg_loader: Callable[[], dict[str, Any]] | None = None,
    providers_stop: Callable[[], Any] | None = None,
    cloud_push: Callable[[dict[str, Any]], tuple[bool, str]] | None = None,
    stop_timeout: float = 120.0,
) -> tuple[bool, str]:
    """Stop Minecraft cleanly, update ownership, and best-effort push delta to Cloud."""
    stopped_mc = True
    try:
        if mc_server is not None and mc_server.is_running():
            stopped_mc = bool(mc_server.stop(timeout_seconds=stop_timeout, force_kill_on_timeout=False))
    except Exception:
        stopped_mc = False

    if providers_stop is not None and stopped_mc:
        try:
            providers_stop()
        except Exception:
            pass

    if not stopped_mc:
        return False, "Minecraft did not stop cleanly before shutdown timeout"

    try:
        if cfg_loader is not None:
            cfg = cfg_loader()
        else:
            from utils.cluster_state import load_cluster_config
            cfg = load_cluster_config()
    except Exception as exc:
        return True, f"Minecraft stopped (config unavailable for sync: {exc})"

    try:
        from utils.cluster_state import append_history, cluster_mutex, load_ownership, save_ownership
        with cluster_mutex(timeout_seconds=5.0):
            own = load_ownership(cfg)
            was_running = str(own.get("mc_state") or "") == "running"
            if was_running:
                own["mc_state"] = "stopped"
                own["mc_pid"] = None
                own["active_providers"] = []
                own["joining_addresses"] = {}
                append_history(own, "server_stopped", "shutdown_guard")
                save_ownership(own)
            is_owner = (not cfg.get("enabled")) or (own.get("owner_id") == cfg.get("node_id"))
    except Exception:
        is_owner = False

    if not (cfg.get("enabled") and is_owner):
        return True, "Minecraft stopped cleanly"

    try:
        if cloud_push is not None:
            ok_p, msg_p = cloud_push(cfg)
            return True, f"Stopped & synced: {msg_p}" if ok_p else f"Stopped (sync deferred: {msg_p})"
        from utils.cloud_sync import cloud_configured, mark_cloud_stopped, push_server_to_cloud
        from utils.s3_client import redact_cloud_secrets
        if cloud_configured(cfg):
            def _mark_pending_sync(err_msg: str) -> None:
                try:
                    with cluster_mutex(timeout_seconds=10.0):
                        o_err = load_ownership(cfg)
                        o_owner = str(o_err.get("owner_id") or "")
                        if not o_owner or o_owner == str(cfg.get("node_id") or ""):
                            o_err["pending_cloud_sync"] = True
                            o_err["last_cloud_sync_error"] = redact_cloud_secrets(str(err_msg))[:400]
                            save_ownership(o_err)
                except Exception:
                    pass

            ok_ms, msg_ms, cs = mark_cloud_stopped(cfg)
            if not ok_ms or cs.get("epoch") is None:
                _mark_pending_sync(msg_ms)
                return True, f"Stopped (sync deferred: {msg_ms})"
            if str(cs.get("owner_id") or "") and str(cs.get("owner_id")) != str(cfg.get("node_id") or ""):
                return True, f"Stopped (sync deferred: cloud owner is {cs.get('owner_id')})"
            ok_p, msg_p, push_info = push_server_to_cloud(cfg, expected_epoch=int(cs["epoch"]))
            if ok_p:
                try:
                    with cluster_mutex(timeout_seconds=10.0):
                        o_ok = load_ownership(cfg)
                        if str(o_ok.get("owner_id") or "") == str(cfg.get("node_id") or "") and str(o_ok.get("mc_state") or "") == "stopped":
                            if isinstance(push_info, dict):
                                if push_info.get("epoch") is not None:
                                    o_ok["epoch"] = int(push_info["epoch"])
                                if push_info.get("manifest_sha256"):
                                    o_ok["last_manifest_sha256"] = str(push_info["manifest_sha256"])
                            o_ok.pop("pending_cloud_sync", None)
                            o_ok.pop("last_cloud_sync_error", None)
                            o_ok.pop("last_cloud_sync_error_at", None)
                            save_ownership(o_ok)
                except Exception:
                    pass
                return True, f"Stopped & synced: {msg_p}"
            _mark_pending_sync(msg_p)
            return True, f"Stopped (sync deferred: {msg_p})"
    except Exception as exc:
        try:
            from utils.s3_client import redact_cloud_secrets as _redact_err
            safe_exc = _redact_err(str(exc))[:400]
        except Exception:
            safe_exc = type(exc).__name__
        try:
            with cluster_mutex(timeout_seconds=10.0):
                o_ex = load_ownership(cfg)
                o_owner_ex = str(o_ex.get("owner_id") or "")
                if not o_owner_ex or o_owner_ex == str(cfg.get("node_id") or ""):
                    o_ex["pending_cloud_sync"] = True
                    o_ex["last_cloud_sync_error"] = safe_exc
                    save_ownership(o_ex)
        except Exception:
            pass
        return True, f"Stopped (sync deferred: {safe_exc})"

    return True, "Minecraft stopped cleanly"
