"""Lightweight loopback-only Minecraft Wake-on-Join TCP proxy.

Listens on ``127.0.0.1:<mc_port>`` while the server is stopped (opt-in via
``wake_on_join: true``) and distinguishes Minecraft Server List Pings
(next_state=1) from actual Login attempts (next_state=2):

- Status ping (next_state=1): replies with a status MOTD without starting anything.
- Login attempt (next_state=2): checks hosting permission / active cluster owner /
  cooldown, sends a clear disconnect message, releases the port, and triggers
  ``mcserver on <mode>`` in a detached background process.

No external dependencies; pure Python stdlib sockets.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

MAX_HANDSHAKE_BYTES = 2048
MAX_CONCURRENT_CONNS = 16
SOCKET_IO_TIMEOUT = 3.0
DEFAULT_WAKE_MODE = "local"
DEFAULT_WAKE_PROVIDERS = ("playit", "tailscale")
VALID_WAKE_PROVIDERS = ("playit", "tailscale", "azure")
DEFAULT_WAKE_COOLDOWN_SECONDS = 90
MIN_WAKE_COOLDOWN_SECONDS = 15
MAX_WAKE_COOLDOWN_SECONDS = 600
WAKE_BIND_HOST = "127.0.0.1"
WAKE_STAMP_NAME = ".mc-wake-proxy.json"
WAKE_START_LOG_NAME = "wake-start.log"
WAKE_START_LOG_MAX_BYTES = 1_048_576

# In-process registry so is_port_listening_tcp() inside the agent never waits on disk.
_ACTIVE_PORTS_LOCK = threading.Lock()
_ACTIVE_PORTS: set[int] = set()
_WARNED_WAKE_TYPOS_LOCK = threading.Lock()
_WARNED_WAKE_TYPOS: set[tuple[str, ...]] = set()


def get_wake_start_log_path(state_dir: Path | None = None) -> Path:
    if state_dir is None:
        from utils.cluster_state import get_cluster_state_dir
        state_dir = get_cluster_state_dir()
    return Path(state_dir) / WAKE_START_LOG_NAME


def relay_ssh_config_warning(cfg: dict[str, Any]) -> str:
    """Return a warning message if 'azure' relay is selected without valid local relay_ssh config."""
    prov = cfg.get("providers") if isinstance(cfg.get("providers"), dict) else {}
    relay = prov.get("relay_ssh") if isinstance(prov.get("relay_ssh"), dict) else {}
    host = str(relay.get("host") or "").strip()
    key_raw = str(relay.get("key_path") or "").strip()
    if not host or not key_raw:
        return (
            "Provider 'azure' selected, but providers.relay_ssh (host/key_path) "
            "is not configured on this PC."
        )
    if not Path(key_raw).expanduser().is_file():
        return f"Provider 'azure' selected, but relay_ssh key file not found: {key_raw}"
    return ""


def _wake_stamp_path(state_dir: Path | None = None) -> Path:
    if state_dir is None:
        from utils.cluster_state import get_cluster_state_dir
        state_dir = get_cluster_state_dir()
    return Path(state_dir) / WAKE_STAMP_NAME


def _write_wake_stamp(port: int, *, state_dir: Path | None = None) -> None:
    p = _wake_stamp_path(state_dir)
    tmp = p.with_suffix(".json.tmp")
    payload = {"pid": os.getpid(), "host": WAKE_BIND_HOST, "port": int(port), "ts": time.time()}
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps(payload), encoding="utf-8")
        os.replace(tmp, p)
    except OSError:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass


def _remove_wake_stamp(*, state_dir: Path | None = None, only_own_pid: bool = True) -> None:
    p = _wake_stamp_path(state_dir)
    try:
        if not p.is_file():
            return
        if only_own_pid:
            raw = json.loads(p.read_text(encoding="utf-8", errors="replace"))
            if isinstance(raw, dict) and int(raw.get("pid") or 0) != os.getpid():
                return
        p.unlink(missing_ok=True)
    except Exception:
        pass


def wake_proxy_is_holding_port(port: int, *, state_dir: Path | None = None) -> bool:
    """Return True if a live PassMyWorld wake proxy currently owns ``127.0.0.1:<port>``."""
    target = int(port)
    with _ACTIVE_PORTS_LOCK:
        if target in _ACTIVE_PORTS:
            return True
    p = _wake_stamp_path(state_dir)
    if not p.is_file():
        return False
    try:
        data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(data, dict):
            return False
        if int(data.get("port") or 0) != target:
            return False
        pid = int(data.get("pid") or 0)
        if pid <= 0:
            return False
        from utils.process_guard import pid_alive
        if pid_alive(pid):
            return True
        # Stale stamp from a crashed agent.
        p.unlink(missing_ok=True)
    except Exception:
        return False
    return False


# ---------------------------------------------------------------------------
# Minimal Minecraft protocol framing (VarInt, String, Status & Disconnect)
# ---------------------------------------------------------------------------

def encode_varint(value: int) -> bytes:
    val = value & 0xFFFFFFFF
    out = bytearray()
    while True:
        byte = val & 0x7F
        val >>= 7
        if val:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("Connection closed")
        buf.extend(chunk)
    return bytes(buf)


def read_varint_from_socket(sock: socket.socket, *, max_bytes: int = 5) -> int:
    num_read = 0
    result = 0
    while True:
        raw = sock.recv(1)
        if not raw:
            raise EOFError("Connection closed")
        b = raw[0]
        result |= (b & 0x7F) << (7 * num_read)
        num_read += 1
        if num_read > max_bytes:
            raise ValueError("VarInt too big")
        if (b & 0x80) == 0:
            return result


def read_varint_from_bytes(buf: bytes, offset: int = 0) -> tuple[int, int]:
    num_read = 0
    result = 0
    while True:
        if offset >= len(buf):
            raise EOFError("Truncated VarInt")
        b = buf[offset]
        offset += 1
        result |= (b & 0x7F) << (7 * num_read)
        num_read += 1
        if num_read > 5:
            raise ValueError("VarInt too big")
        if (b & 0x80) == 0:
            return result, offset


def encode_mc_string(text: str) -> bytes:
    raw = text.encode("utf-8")
    return encode_varint(len(raw)) + raw


def build_mc_packet(packet_id: int, payload: bytes) -> bytes:
    body = encode_varint(packet_id) + payload
    return encode_varint(len(body)) + body


def build_status_response(motd: str, protocol_version: int = 767) -> bytes:
    doc = {
        "version": {"name": "PassMyWorld", "protocol": int(protocol_version)},
        "players": {"max": 0, "online": 0, "sample": []},
        "description": {"text": str(motd)},
    }
    return build_mc_packet(0x00, encode_mc_string(json.dumps(doc, ensure_ascii=False)))


def build_login_disconnect(message: str) -> bytes:
    return build_mc_packet(0x00, encode_mc_string(json.dumps({"text": str(message)}, ensure_ascii=False)))


def parse_handshake_packet(payload: bytes) -> dict[str, Any]:
    """Parse a Minecraft handshake packet body (starting at packet ID)."""
    pkt_id, off = read_varint_from_bytes(payload, 0)
    if pkt_id != 0x00:
        raise ValueError(f"Expected handshake packet 0x00, got 0x{pkt_id:02x}")
    proto_ver, off = read_varint_from_bytes(payload, off)
    host_len, off = read_varint_from_bytes(payload, off)
    if host_len < 0 or host_len > 1024 or off + host_len + 2 > len(payload):
        raise ValueError("Malformed handshake host/port")
    host = payload[off : off + host_len].decode("utf-8", errors="replace")
    off += host_len
    (port,) = struct.unpack(">H", payload[off : off + 2])
    off += 2
    next_state, _ = read_varint_from_bytes(payload, off)
    return {
        "protocol_version": proto_ver,
        "host": host,
        "port": port,
        "next_state": next_state,
    }


def _read_mc_packet(sock: socket.socket, *, max_len: int = MAX_HANDSHAKE_BYTES) -> bytes:
    pkt_len = read_varint_from_socket(sock, max_bytes=3)
    if pkt_len <= 0 or pkt_len > max_len:
        raise ValueError(f"Invalid packet length: {pkt_len}")
    return _read_exact(sock, pkt_len)


def normalize_wake_mode(mode: Any) -> str:
    m = str(mode or DEFAULT_WAKE_MODE).strip().lower()
    return m if m in ("local", "crossplay") else DEFAULT_WAKE_MODE


def normalize_wake_providers(raw: Any, *, strict: bool = False, warn: bool = False) -> list[str]:
    """Normalize configured Wake-on-Join crossplay providers.

    - Unset / empty config defaults to ``["playit", "tailscale"]``.
    - Non-empty invalid entries emit an optional one-shot warning; if nothing
      valid remains, fail closed to private ``["tailscale"]`` so a typo never
      unexpectedly opens a public Playit tunnel.
    """
    tokens: list[str]
    if raw is None:
        if strict:
            raise ValueError("Specify at least one provider: playit, tailscale, azure, full")
        return list(DEFAULT_WAKE_PROVIDERS)
    if isinstance(raw, str):
        tokens = [t.strip() for t in raw.replace(" ", ",").split(",") if t.strip()]
    elif isinstance(raw, (list, tuple, set)):
        tokens = [str(t).strip() for t in raw if str(t).strip()]
    else:
        if strict:
            raise ValueError("Invalid providers value. Valid: playit, tailscale, azure, full")
        if warn:
            key = (repr(raw),)
            with _WARNED_WAKE_TYPOS_LOCK:
                if key not in _WARNED_WAKE_TYPOS:
                    _WARNED_WAKE_TYPOS.add(key)
                    print(
                        f"[WARN] Invalid wake_providers value {raw!r}; defaulting to 'tailscale'. "
                        "Valid: playit, tailscale, azure, full",
                        file=sys.stderr,
                    )
        return ["tailscale"]

    out: list[str] = []
    unknown: list[str] = []
    for tok_raw in tokens:
        tok = tok_raw.lower()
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
            for p in VALID_WAKE_PROVIDERS:
                if p not in out:
                    out.append(p)
        else:
            if strict:
                raise ValueError(f"Unknown provider '{tok_raw}'. Valid: playit, tailscale, azure, full")
            unknown.append(tok_raw)

    if unknown and warn:
        key = tuple(sorted({u.lower() for u in unknown}))
        with _WARNED_WAKE_TYPOS_LOCK:
            if key not in _WARNED_WAKE_TYPOS:
                _WARNED_WAKE_TYPOS.add(key)
                fallback_note = " Falling back to 'tailscale'." if not out else ""
                print(
                    f"[WARN] Ignoring unknown wake provider(s): {', '.join(unknown)}. "
                    f"Valid: playit, tailscale, azure, full.{fallback_note}",
                    file=sys.stderr,
                )

    if not out:
        if strict:
            raise ValueError("Specify at least one provider: playit, tailscale, azure, full")
        if unknown:
            return ["tailscale"]
        return list(DEFAULT_WAKE_PROVIDERS)
    return out


def clamp_wake_cooldown(seconds: Any) -> int:
    try:
        val = int(seconds)
    except (TypeError, ValueError):
        val = DEFAULT_WAKE_COOLDOWN_SECONDS
    return max(MIN_WAKE_COOLDOWN_SECONDS, min(MAX_WAKE_COOLDOWN_SECONDS, val))


def _default_spawn_wake_start(cfg: dict[str, Any], mode: str) -> tuple[bool, str]:
    """Launch ``mc_cli.py on <mode> [providers...]`` in a detached subprocess."""
    repo_root = Path(__file__).resolve().parent.parent
    cli_path = repo_root / "mc_cli.py"
    if not cli_path.is_file():
        return False, f"CLI script not found: {cli_path}"
    norm_mode = normalize_wake_mode(mode)
    provs = normalize_wake_providers(cfg.get("wake_providers"), warn=True) if norm_mode == "crossplay" else []
    cmd = [sys.executable, str(cli_path), "on", norm_mode, *provs]
    env = os.environ.copy()
    env["MCSERVER_PLAIN_UI"] = "1"
    env["MCSERVER_WAKE_STARTED"] = "1"
    env["PYTHONUNBUFFERED"] = "1"
    env.setdefault("PYTHONPATH", str(repo_root))
    from utils.cluster_state import get_cluster_state_dir
    _st_dir = get_cluster_state_dir().resolve()
    for _k in ("MC_SERVER_PROFILE", "MC_BASE_STATE_DIR", "MC_AGENT_PINNED_PROFILE", "MC_CLUSTER_STATE_DIR"):
        env.pop(_k, None)
    if _st_dir.parent.name == "profiles":
        env["MC_BASE_STATE_DIR"] = str(_st_dir.parent.parent)
        env["MC_SERVER_PROFILE"] = _st_dir.name
    else:
        env["MC_CLUSTER_STATE_DIR"] = str(_st_dir)
    log_path = get_wake_start_log_path(_st_dir)
    log_fh = None
    try:
        _st_dir.mkdir(parents=True, exist_ok=True)
        mode_open = "wb" if (log_path.is_file() and log_path.stat().st_size > WAKE_START_LOG_MAX_BYTES) else "ab"
        log_fh = open(log_path, mode_open)
        prov_lbl = f" {','.join(provs)}" if provs else ""
        header = f"\n=== Wake start {norm_mode}{prov_lbl} @ {time.strftime('%Y-%m-%d %H:%M:%S')} ===\n"
        log_fh.write(header.encode("utf-8", errors="replace"))
        log_fh.flush()
    except OSError:
        if log_fh is not None:
            try:
                log_fh.close()
            except OSError:
                pass
        log_fh = None
    kwargs: dict[str, Any] = {
        "cwd": str(repo_root),
        "env": env,
        "stdin": subprocess.DEVNULL,
        "stdout": log_fh if log_fh is not None else subprocess.DEVNULL,
        "stderr": subprocess.STDOUT if log_fh is not None else subprocess.DEVNULL,
        "close_fds": True,
    }
    if os.name == "nt":
        flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        flags |= getattr(subprocess, "CREATE_NO_WINDOW", 0)
        kwargs["creationflags"] = flags
    else:
        kwargs["start_new_session"] = True
    try:
        subprocess.Popen(cmd, **kwargs)
        return True, (f"Triggered (log: {log_path})" if log_fh is not None else "Triggered")
    except Exception as exc:
        return False, str(exc)
    finally:
        if log_fh is not None:
            try:
                log_fh.close()
            except OSError:
                pass


def send_desktop_notification(title: str, message: str, *, timeout: float = 3.0) -> bool:
    """Send a best-effort OS desktop notification when a wake-started server is ready."""
    t_clean = str(title or "PassMyWorld").strip()[:80]
    m_clean = str(message or "").strip()[:240]
    if not m_clean:
        return False
    try:
        if os.name == "nt":
            if not shutil.which("powershell"):
                return False
            # Pass text via single-quoted PowerShell escaping inside -EncodedCommand to prevent injection.
            def _ps_q(s: str) -> str:
                return "'" + s.replace("'", "''") + "'"
            ps_script = (
                "Add-Type -AssemblyName System.Windows.Forms;"
                "$n = New-Object System.Windows.Forms.NotifyIcon;"
                "$n.Icon = [System.Drawing.SystemIcons]::Information;"
                "$n.Visible = $true;"
                f"$n.ShowBalloonTip(5000, {_ps_q(t_clean)}, {_ps_q(m_clean)}, [System.Windows.Forms.ToolTipIcon]::Info);"
                "Start-Sleep -Milliseconds 1500; $n.Dispose()"
            )
            enc = base64.b64encode(ps_script.encode("utf-16-le")).decode("ascii")
            subprocess.Popen(
                ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-EncodedCommand", enc],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            return True
        notify_bin = shutil.which("notify-send")
        if notify_bin and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            subprocess.run(
                [notify_bin, "-a", "PassMyWorld", t_clean, m_clean],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=timeout,
                check=False,
            )
            return True
    except Exception:
        pass
    return False


def _parse_host_port(addr: str, default_port: int = 25565) -> tuple[str, int]:
    """Parse ``host``, ``host:port``, or ``[ipv6]:port`` safely."""
    s = str(addr or "").strip()
    if not s or any(ch.isspace() or ord(ch) < 32 for ch in s):
        return "", 0
    if s.startswith("["):
        if "]:" in s:
            host_p, port_s = s[1:].rsplit("]:", 1)
            try:
                return host_p.strip(), int(port_s)
            except ValueError:
                return "", 0
        if s.endswith("]"):
            return s[1:-1].strip(), int(default_port)
        return "", 0
    if s.count(":") == 1:
        host_p, port_s = s.split(":", 1)
        try:
            return host_p.strip(), int(port_s)
        except ValueError:
            return "", 0
    try:
        ipaddress.ip_address(s)
        return s, int(default_port)
    except ValueError:
        return (s, int(default_port)) if ":" not in s else ("", 0)


def _is_self_loop_target(host: str, port: int, local_mc_port: int) -> bool:
    h = str(host or "").strip().lower()
    if int(port) != int(local_mc_port):
        return False
    if h in ("localhost", "127.0.0.1", "::1", "0.0.0.0", "::"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def resolve_active_remote_host(cfg: dict[str, Any]) -> dict[str, Any] | None:
    """Return structured info for an active remote cluster host, or ``None``."""
    if not cfg.get("enabled"):
        return None
    my_id = str(cfg.get("node_id") or "").strip()
    local_mc_port = int(cfg.get("mc_port") or 25565)
    peers = cfg.get("peers") if isinstance(cfg.get("peers"), dict) else {}

    def _peer_target(pid: str, addrs: dict[str, Any], default_mc_port: int, default_vc_port: int) -> tuple[str, int, int, str]:
        pinfo = peers.get(pid) if isinstance(peers.get(pid), dict) else {}
        join_hint = str(
            addrs.get("duckdns")
            or addrs.get("playit")
            or addrs.get("tailscale")
            or addrs.get("azure")
            or pinfo.get("tailscale_ip")
            or ""
        ).strip()
        # Prefer Tailscale/direct endpoint for lowest-latency forwarding & UDP Voice Chat.
        cand = str(addrs.get("tailscale") or pinfo.get("tailscale_ip") or join_hint).strip()
        host, port = _parse_host_port(cand, default_port=default_mc_port)
        if not host or port <= 0 or port > 65535 or _is_self_loop_target(host, port, local_mc_port):
            host, port = "", 0
        vc_raw = addrs.get("voicechat_tailscale") or ""
        vc_port = int(default_vc_port or 0)
        if vc_raw:
            vc_clean = str(vc_raw).split("(", 1)[0].strip()
            _, parsed_vc = _parse_host_port(vc_clean, default_port=vc_port)
            if 0 < parsed_vc <= 65535:
                vc_port = parsed_vc
        return host, port, vc_port, join_hint

    try:
        from utils.cloud_sync import cloud_configured, fetch_cloud_state
        if cloud_configured(cfg):
            ok_c, _, cstate = fetch_cloud_state(cfg)
            if ok_c and isinstance(cstate, dict):
                owner_id = str(cstate.get("owner_id") or "").strip()
                owner_name = str(cstate.get("owner_name") or owner_id)
                mc_st = str(cstate.get("mc_state") or "").strip().lower()
                if owner_id and owner_id != my_id and mc_st in ("running", "paused", "starting"):
                    addrs = cstate.get("joining_addresses") or {}
                    p_mc_port = int(cfg.get("mc_port") or 25565)
                    p_vc_port = int(cfg.get("voicechat_port") or 0)
                    host, port, vc_port, join_hint = _peer_target(owner_id, addrs, p_mc_port, p_vc_port)
                    return {
                        "owner_name": owner_name,
                        "node_id": owner_id,
                        "join_hint": join_hint,
                        "host": host,
                        "mc_port": port,
                        "vc_port": vc_port,
                        "mc_state": mc_st,
                    }
    except Exception:
        pass
    try:
        from utils.cluster_state import query_peer_status
        for pid, pinfo in peers.items():
            if pid == my_id or not isinstance(pinfo, dict):
                continue
            ok_p, _, pdata = query_peer_status(cfg, pid, timeout=1.5)
            if ok_p and isinstance(pdata, dict):
                pr = pdata.get("runtime") or {}
                if pr.get("running"):
                    po = pdata.get("ownership") or {}
                    owner_name = str(po.get("owner_name") or pinfo.get("name") or pid)
                    addrs = po.get("joining_addresses") or {}
                    p_mc_port = int((pdata.get("config") or {}).get("mc_port") or cfg.get("mc_port") or 25565)
                    p_vc_port = int((pdata.get("config") or {}).get("voicechat_port") or cfg.get("voicechat_port") or 0)
                    host, port, vc_port, join_hint = _peer_target(pid, addrs, p_mc_port, p_vc_port)
                    return {
                        "owner_name": owner_name,
                        "node_id": pid,
                        "join_hint": join_hint,
                        "host": host,
                        "mc_port": port,
                        "vc_port": vc_port,
                        "mc_state": "running",
                    }
    except Exception:
        pass
    return None


def _check_other_host_active(cfg: dict[str, Any]) -> tuple[bool, str, str]:
    """Best-effort check whether another cluster member is currently hosting.

    Returns ``(other_active, owner_label, join_address)``.
    """
    info = resolve_active_remote_host(cfg)
    if info is None:
        return False, "", ""
    return True, str(info.get("owner_name") or ""), str(info.get("join_hint") or "")


def _pipe_tcp_oneway(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _build_starting_motd(cfg: dict[str, Any], elapsed_s: float) -> str:
    """Build a friendly live MOTD showing startup stage and elapsed time."""
    el = max(0, int(elapsed_s))
    stage = ""
    try:
        from utils.tui import detect_mc_log_stage
        srv_dir = str(cfg.get("server_dir") or "").strip()
        if srv_dir:
            stage = str(detect_mc_log_stage(srv_dir, float(el)) or "").strip()
    except Exception:
        stage = ""
    if stage:
        return f"PassMyWorld: Starting... {el}s ({stage})"
    return f"PassMyWorld: Starting server... {el}s"


class UdpVoiceForwarder:
    """Reference-counted loopback UDP relay for Simple Voice Chat while auto-connected."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._refcount = 0
        self._sock: socket.socket | None = None
        self._local_port = 0
        self._remote: tuple[str, int] | None = None
        self._client_addr: tuple[str, int] | None = None
        self._stop_evt = threading.Event()

    def acquire(self, local_vc_port: int, remote_host: str, remote_vc_port: int) -> bool:
        if local_vc_port <= 0 or remote_vc_port <= 0 or not remote_host:
            return False
        with self._lock:
            target = (str(remote_host), int(remote_vc_port))
            if self._sock is not None and self._local_port == int(local_vc_port) and self._remote == target:
                self._refcount += 1
                return True
            if self._sock is not None:
                self._stop_locked()
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.bind((WAKE_BIND_HOST, int(local_vc_port)))
                sock.settimeout(0.5)
            except OSError:
                try:
                    sock.close()
                except OSError:
                    pass
                return False
            self._sock = sock
            self._local_port = int(local_vc_port)
            self._remote = target
            self._client_addr = None
            self._refcount = 1
            self._stop_evt = threading.Event()
            threading.Thread(
                target=self._loop,
                args=(sock, target, self._stop_evt),
                name=f"pmw-vc-relay-{local_vc_port}",
                daemon=True,
            ).start()
            return True

    def release(self) -> None:
        with self._lock:
            if self._refcount > 0:
                self._refcount -= 1
            if self._refcount <= 0:
                self._stop_locked()

    def stop_all(self) -> None:
        with self._lock:
            self._refcount = 0
            self._stop_locked()

    def _stop_locked(self) -> None:
        self._stop_evt.set()
        sock = self._sock
        self._sock = None
        self._local_port = 0
        self._remote = None
        self._client_addr = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def _loop(self, sock: socket.socket, remote: tuple[str, int], stop_evt: threading.Event) -> None:
        try:
            remote_ip = socket.gethostbyname(remote[0])
        except OSError:
            remote_ip = remote[0]
        remote_ep = (remote_ip, int(remote[1]))
        while not stop_evt.is_set():
            try:
                data, sender = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            sender_ip, sender_port = sender[0], sender[1]
            if sender == remote_ep:
                with self._lock:
                    caddr = self._client_addr
                if caddr is not None:
                    try:
                        sock.sendto(data, caddr)
                    except OSError:
                        continue
            elif sender_ip == WAKE_BIND_HOST:
                with self._lock:
                    self._client_addr = (sender_ip, sender_port)
                try:
                    sock.sendto(data, remote_ep)
                except OSError:
                    continue


class WakeProxyManager:
    """Thread-safe lifecycle manager for the loopback Minecraft wake listener."""

    def __init__(
        self,
        mc_server: Any,
        *,
        cfg_loader: Callable[[], dict[str, Any]] | None = None,
        start_launcher: Callable[[dict[str, Any], str], tuple[bool, str]] | None = None,
        other_host_checker: Callable[[dict[str, Any]], tuple[bool, str, str]] | None = None,
        remote_host_resolver: Callable[[dict[str, Any]], dict[str, Any] | None] | None = None,
        runtime_inspector: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        state_dir: Path | None = None,
    ) -> None:
        self._mc_server = mc_server
        self._cfg_loader = cfg_loader
        self._start_launcher = start_launcher or _default_spawn_wake_start
        self._other_host_checker = other_host_checker
        self._remote_host_resolver = remote_host_resolver
        self._runtime_inspector = runtime_inspector
        self._state_dir = state_dir
        self._vc_forwarder = UdpVoiceForwarder()

        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._port: int = 0
        self._thread: threading.Thread | None = None
        self._stop_evt = threading.Event()
        self._suspended = False
        self._saw_running = False
        self._last_trigger_ts = 0.0
        self._last_trigger_msg = ""
        self._last_error = ""
        self._conn_sem = threading.Semaphore(MAX_CONCURRENT_CONNS)
        # Cached status check for rapid server-list refreshes (5s TTL).
        self._other_cache: tuple[float, bool, str, str] = (0.0, False, "", "")

    def _load_cfg(self) -> dict[str, Any]:
        if self._cfg_loader is not None:
            return dict(self._cfg_loader())
        from utils.cluster_state import load_cluster_config
        return load_cluster_config()

    def _inspect_rt(self, cfg: dict[str, Any]) -> dict[str, Any]:
        if self._runtime_inspector is not None:
            return dict(self._runtime_inspector(cfg))
        from utils.process_guard import inspect_minecraft_runtime
        return inspect_minecraft_runtime(
            cfg.get("server_dir") or "",
            server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
            tmux_session=cfg.get("tmux_session", "mc-cardboard"),
            mc_port=int(cfg.get("mc_port", 25565)),
        )

    def _is_listening_locked(self) -> bool:
        return self._sock is not None

    def is_listening(self) -> bool:
        with self._lock:
            return self._is_listening_locked()

    def status(self) -> dict[str, Any]:
        try:
            cfg = self._load_cfg()
        except Exception:
            cfg = {}
        with self._lock:
            cooldown = clamp_wake_cooldown(cfg.get("wake_cooldown_seconds"))
            rem = max(0, int(cooldown - (time.monotonic() - self._last_trigger_ts))) if self._last_trigger_ts > 0 else 0
            return {
                "enabled": bool(cfg.get("wake_on_join", False)),
                "mode": normalize_wake_mode(cfg.get("wake_mode")),
                "providers": normalize_wake_providers(cfg.get("wake_providers")),
                "cooldown_seconds": cooldown,
                "cooldown_remaining": rem,
                "listening": self._sock is not None,
                "host": WAKE_BIND_HOST,
                "port": self._port or int(cfg.get("mc_port") or 25565),
                "suspended": self._suspended,
                "last_trigger_msg": self._last_trigger_msg,
                "last_error": self._last_error,
                "log_path": str(get_wake_start_log_path(self._state_dir)),
            }

    def _resolve_remote_info(self, cfg: dict[str, Any]) -> dict[str, Any] | None:
        if self._remote_host_resolver is not None:
            return self._remote_host_resolver(cfg)
        if self._other_host_checker is not None:
            other_on, owner, addr = self._other_host_checker(cfg)
            if not other_on:
                return None
            host, port = _parse_host_port(addr, default_port=int(cfg.get("mc_port") or 25565))
            return {
                "owner_name": owner,
                "node_id": "",
                "join_hint": addr,
                "host": host,
                "mc_port": port,
                "vc_port": 0,
                "mc_state": "running",
            }
        return resolve_active_remote_host(cfg)

    def _stop_listener_locked(self) -> None:
        sock = self._sock
        port = self._port
        self._stop_evt.set()
        self._sock = None
        self._port = 0
        self._vc_forwarder.stop_all()
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        if port:
            with _ACTIVE_PORTS_LOCK:
                _ACTIVE_PORTS.discard(port)
            _remove_wake_stamp(state_dir=self._state_dir, only_own_pid=True)

    def _start_listener_locked(self, port: int) -> bool:
        if self._sock is not None and self._port == port:
            return True
        if self._sock is not None:
            self._stop_listener_locked()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if os.name != "nt":
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((WAKE_BIND_HOST, int(port)))
            srv.listen(8)
            srv.settimeout(0.5)
        except OSError as exc:
            self._last_error = f"Could not bind {WAKE_BIND_HOST}:{port}: {exc}"
            try:
                srv.close()
            except OSError:
                pass
            return False
        self._last_error = ""
        self._stop_evt = threading.Event()
        self._sock = srv
        self._port = int(port)
        with _ACTIVE_PORTS_LOCK:
            _ACTIVE_PORTS.add(int(port))
        _write_wake_stamp(int(port), state_dir=self._state_dir)
        t = threading.Thread(
            target=self._accept_loop,
            args=(srv, self._stop_evt),
            name=f"pmw-wake-{port}",
            daemon=True,
        )
        self._thread = t
        t.start()
        return True

    def suspend(self) -> None:
        """Temporarily release ``mc_port`` so Minecraft can bind it."""
        with self._lock:
            self._suspended = True
            self._stop_listener_locked()

    def resume(self) -> dict[str, Any]:
        """Allow the wake listener to bind again on the next sync tick."""
        with self._lock:
            self._suspended = False
        return self.sync()

    def stop(self) -> None:
        """Permanently stop the wake listener (agent shutdown)."""
        with self._lock:
            self._suspended = True
            self._saw_running = False
            self._stop_listener_locked()

    def sync(self) -> dict[str, Any]:
        """Reconcile listener state with current config and runtime state."""
        try:
            cfg = self._load_cfg()
        except Exception as exc:
            with self._lock:
                self._last_error = str(exc)
            return self.status()

        enabled = bool(cfg.get("wake_on_join", False))
        port = int(cfg.get("mc_port") or 25565)
        mc_running = bool(self._mc_server is not None and self._mc_server.is_running())
        mc_paused = False
        try:
            from utils.cluster_state import load_ownership
            mc_paused = str(load_ownership(cfg).get("mc_state") or "").strip().lower() == "paused"
        except Exception:
            mc_paused = False
        with self._lock:
            if mc_running:
                self._saw_running = True
            elif self._saw_running:
                # Server crashed or exited via in-game /stop without calling /v1/local/stop.
                self._saw_running = False
                self._suspended = False
        if not enabled or mc_running or mc_paused:
            with self._lock:
                self._stop_listener_locked()
            return self.status()

        with self._lock:
            if self._suspended:
                self._stop_listener_locked()
                skip_bind = True
            else:
                cooldown = clamp_wake_cooldown(cfg.get("wake_cooldown_seconds"))
                if self._last_trigger_ts > 0 and (time.monotonic() - self._last_trigger_ts) < cooldown:
                    # Keep port free while a recently triggered start is booting.
                    skip_bind = True
                else:
                    skip_bind = False
                    need_bind = self._sock is None or self._port != port
        if skip_bind:
            return self.status()

        if need_bind:
            rt = self._inspect_rt(cfg)
            if rt.get("running"):
                with self._lock:
                    self._stop_listener_locked()
                return self.status()
            with self._lock:
                if not self._suspended and not (self._mc_server is not None and self._mc_server.is_running()):
                    self._start_listener_locked(port)
        return self.status()

    def _accept_loop(self, srv: socket.socket, stop_evt: threading.Event) -> None:
        while not stop_evt.is_set():
            try:
                conn, _addr = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not self._conn_sem.acquire(blocking=False):
                try:
                    conn.close()
                except OSError:
                    pass
                continue
            t = threading.Thread(
                target=self._handle_client,
                args=(conn,),
                daemon=True,
            )
            t.start()

    def _cached_other_host(self, cfg: dict[str, Any]) -> dict[str, Any] | None:
        now = time.monotonic()
        ts, info = self._other_cache if len(self._other_cache) == 2 else (0.0, None)
        if now - ts < 5.0:
            return info
        info = self._resolve_remote_info(cfg)
        self._other_cache = (now, info)  # type: ignore[assignment]
        return info

    def _relay_tcp_stream(
        self,
        conn: socket.socket,
        initial_bytes: bytes,
        remote_info: dict[str, Any],
        cfg: dict[str, Any],
        *,
        is_login: bool,
    ) -> bool:
        """Forward Minecraft TCP stream (and UDP Voice Chat on login) to an active friend host."""
        r_host = str(remote_info.get("host") or "").strip()
        r_port = int(remote_info.get("mc_port") or 0)
        if not r_host or r_port <= 0 or r_port > 65535:
            return False
        local_mc_port = int(cfg.get("mc_port") or 25565)
        if _is_self_loop_target(r_host, r_port, local_mc_port):
            return False
        try:
            upstream = socket.create_connection((r_host, r_port), timeout=1.5)
        except OSError:
            return False

        vc_acquired = False
        try:
            upstream.sendall(initial_bytes)
            if is_login:
                conn.settimeout(None)
                upstream.settimeout(None)
                remote_vc = int(remote_info.get("vc_port") or 0)
                if 0 < remote_vc <= 65535:
                    # Simple Voice Chat connects to the port advertised by the remote server.
                    vc_acquired = self._vc_forwarder.acquire(remote_vc, r_host, remote_vc)
            else:
                conn.settimeout(SOCKET_IO_TIMEOUT)
                upstream.settimeout(SOCKET_IO_TIMEOUT)
            t1 = threading.Thread(target=_pipe_tcp_oneway, args=(conn, upstream), daemon=True)
            t2 = threading.Thread(target=_pipe_tcp_oneway, args=(upstream, conn), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
            return True
        finally:
            if vc_acquired:
                self._vc_forwarder.release()
            try:
                upstream.close()
            except OSError:
                pass

    def _handle_client(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(SOCKET_IO_TIMEOUT)
            hs_payload = _read_mc_packet(conn)
            raw_hs = encode_varint(len(hs_payload)) + hs_payload
            hs = parse_handshake_packet(hs_payload)
            proto = int(hs["protocol_version"])
            next_state = int(hs["next_state"])

            if next_state == 1:
                self._handle_status(conn, proto, raw_hs)
            elif next_state == 2:
                self._handle_login(conn, raw_hs)
        except (EOFError, OSError, ValueError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass
            self._conn_sem.release()

    def _handle_status(self, conn: socket.socket, proto: int, raw_hs: bytes) -> None:
        # Expect Status Request (0x00, empty payload).
        try:
            req = _read_mc_packet(conn, max_len=16)
            raw_req = encode_varint(len(req)) + req
            pkt_id, _ = read_varint_from_bytes(req, 0)
            if pkt_id != 0x00:
                return
        except (EOFError, OSError, ValueError):
            return

        cfg = self._load_cfg()
        cooldown = clamp_wake_cooldown(cfg.get("wake_cooldown_seconds"))
        with self._lock:
            elapsed = (time.monotonic() - self._last_trigger_ts) if self._last_trigger_ts > 0 else 0.0
            in_cooldown = self._last_trigger_ts > 0 and elapsed < cooldown
        if in_cooldown:
            motd = _build_starting_motd(cfg, elapsed)
        else:
            remote_info = self._cached_other_host(cfg)
            if remote_info is not None:
                if (
                    bool(cfg.get("wake_auto_connect", True))
                    and str(remote_info.get("mc_state") or "running") == "running"
                    and self._relay_tcp_stream(conn, raw_hs + raw_req, remote_info, cfg, is_login=False)
                ):
                    return
                owner = str(remote_info.get("owner_name") or "peer")
                addr = str(remote_info.get("join_hint") or "")
                suffix = f" ({addr})" if addr else ""
                motd = f"PassMyWorld: Online on {owner}{suffix}"
            else:
                motd = "PassMyWorld: Offline — Join to auto-start!"

        conn.sendall(build_status_response(motd, proto))
        # Optional Ping packet (0x01 + 8-byte payload).
        try:
            ping_pkt = _read_mc_packet(conn, max_len=32)
            pid, off = read_varint_from_bytes(ping_pkt, 0)
            if pid == 0x01 and len(ping_pkt) - off == 8:
                conn.sendall(build_mc_packet(0x01, ping_pkt[off:]))
        except (EOFError, OSError, ValueError):
            pass

    def _handle_login(self, conn: socket.socket, raw_hs: bytes) -> None:
        # Read Login Start packet best-effort so we can forward it intact on auto-connect.
        raw_login = b""
        try:
            login_body = _read_mc_packet(conn, max_len=512)
            raw_login = encode_varint(len(login_body)) + login_body
        except (EOFError, OSError, ValueError):
            pass

        cfg = self._load_cfg()
        if not bool(cfg.get("wake_on_join", False)):
            conn.sendall(build_login_disconnect("PassMyWorld: Wake-on-Join is disabled."))
            return

        if cfg.get("enabled"):
            from utils.cluster_state import has_cluster_perm
            if not has_cluster_perm(cfg, "can_host"):
                conn.sendall(build_login_disconnect("PassMyWorld: Hosting permission ('can_host') is disabled for this member."))
                return

        remote_info = self._resolve_remote_info(cfg)
        if remote_info is not None:
            owner = str(remote_info.get("owner_name") or "peer")
            addr = str(remote_info.get("join_hint") or "")
            if (
                bool(cfg.get("wake_auto_connect", True))
                and str(remote_info.get("mc_state") or "running") == "running"
                and raw_login
                and self._relay_tcp_stream(conn, raw_hs + raw_login, remote_info, cfg, is_login=True)
            ):
                return
            hint = f"\nJoin: {addr}" if addr else ""
            conn.sendall(build_login_disconnect(f"PassMyWorld: Already hosted by {owner}.{hint}"))
            return

        cooldown = clamp_wake_cooldown(cfg.get("wake_cooldown_seconds"))
        mode = normalize_wake_mode(cfg.get("wake_mode"))
        provs = normalize_wake_providers(cfg.get("wake_providers")) if mode == "crossplay" else []
        mode_lbl = f"'{mode}' ({','.join(provs)})" if provs else f"'{mode}'"
        with self._lock:
            now = time.monotonic()
            if self._last_trigger_ts > 0 and (now - self._last_trigger_ts) < cooldown:
                rem = max(1, int(cooldown - (now - self._last_trigger_ts)))
                conn.sendall(build_login_disconnect(f"PassMyWorld: Server is starting... rejoin in ~{rem}s."))
                return
            self._last_trigger_ts = now
            self._last_trigger_msg = f"Triggered {mode_lbl} wake start"

        try:
            conn.sendall(build_login_disconnect("PassMyWorld: Starting server now! Rejoin in 30-60 seconds."))
        except OSError:
            pass

        # Release mc_port immediately before spawning mcserver on so Java can bind it cleanly.
        with self._lock:
            self._stop_listener_locked()

        def _launch() -> None:
            ok, msg = self._start_launcher(cfg, mode)
            with self._lock:
                if ok:
                    self._last_trigger_msg = f"Start triggered {mode_lbl} ({time.strftime('%H:%M:%S')}) — see {WAKE_START_LOG_NAME}"
                else:
                    self._last_error = f"Wake launch failed: {msg}"
                    self._last_trigger_ts = 0.0

        threading.Thread(target=_launch, name="pmw-wake-launch", daemon=True).start()


# ---------------------------------------------------------------------------
# Idle Auto-Off watcher (stops server after N minutes with 0 players online)
# ---------------------------------------------------------------------------

DEFAULT_IDLE_SHUTDOWN_ENABLED = True
DEFAULT_IDLE_SHUTDOWN_MINUTES = 5
MIN_IDLE_SHUTDOWN_MINUTES = 1
MAX_IDLE_SHUTDOWN_MINUTES = 1440
DEFAULT_IDLE_GRACE_SECONDS = 60.0
IDLE_TRIGGER_BACKOFF_SECONDS = 60.0


def clamp_idle_minutes(minutes: Any) -> int:
    try:
        val = int(minutes)
    except (TypeError, ValueError):
        val = DEFAULT_IDLE_SHUTDOWN_MINUTES
    return max(MIN_IDLE_SHUTDOWN_MINUTES, min(MAX_IDLE_SHUTDOWN_MINUTES, val))


def query_mc_players_online(
    port: int,
    *,
    host: str = "127.0.0.1",
    server_dir: str | Path | None = None,
    protocol_version: int = 767,
    timeout: float = 2.0,
) -> int | None:
    """Query a running Minecraft Java server via Status Ping and return ``players.online``.

    Returns ``None`` if the server cannot be reached or does not return a valid count.
    """
    from utils.process_guard import _tcp_probe_hosts

    probe_hosts = _tcp_probe_hosts(server_dir, host=host) if server_dir is not None else [host]
    hs = build_mc_packet(
        0x00,
        encode_varint(protocol_version)
        + encode_mc_string(host)
        + struct.pack(">H", int(port))
        + encode_varint(1),
    )
    req = build_mc_packet(0x00, b"")
    for probe_host in probe_hosts:
        try:
            with socket.create_connection((probe_host, int(port)), timeout=timeout) as s:
                s.settimeout(timeout)
                s.sendall(hs)
                s.sendall(req)
                body = _read_mc_packet(s, max_len=65536)
                pkt_id, off = read_varint_from_bytes(body, 0)
                if pkt_id != 0x00:
                    continue
                str_len, off = read_varint_from_bytes(body, off)
                if str_len < 0 or off + str_len > len(body):
                    continue
                doc = json.loads(body[off : off + str_len].decode("utf-8", errors="replace"))
                players = doc.get("players") if isinstance(doc, dict) else None
                if isinstance(players, dict) and "online" in players:
                    online = int(players["online"])
                    if online >= 0:
                        return online
        except (EOFError, OSError, ValueError, TypeError, json.JSONDecodeError):
            continue
    return None


def _default_spawn_idle_stop(cfg: dict[str, Any]) -> tuple[bool, str]:
    """Launch ``mc_cli.py off`` in a detached non-interactive subprocess."""
    repo_root = Path(__file__).resolve().parent.parent
    cli_path = repo_root / "mc_cli.py"
    if not cli_path.is_file():
        return False, f"CLI script not found: {cli_path}"
    cmd = [sys.executable, str(cli_path), "off"]
    env = os.environ.copy()
    env["MCSERVER_PLAIN_UI"] = "1"
    env["MCSERVER_SKIP_BACKUP_PROMPT"] = "1"
    env.setdefault("PYTHONPATH", str(repo_root))
    from utils.cluster_state import get_cluster_state_dir
    _st_dir = get_cluster_state_dir().resolve()
    for _k in ("MC_SERVER_PROFILE", "MC_BASE_STATE_DIR", "MC_AGENT_PINNED_PROFILE", "MC_CLUSTER_STATE_DIR"):
        env.pop(_k, None)
    if _st_dir.parent.name == "profiles":
        env["MC_BASE_STATE_DIR"] = str(_st_dir.parent.parent)
        env["MC_SERVER_PROFILE"] = _st_dir.name
    else:
        env["MC_CLUSTER_STATE_DIR"] = str(_st_dir)
    kwargs: dict[str, Any] = {
        "cwd": str(repo_root),
        "env": env,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
    }
    if os.name == "nt":
        flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        flags |= getattr(subprocess, "CREATE_NO_WINDOW", 0)
        kwargs["creationflags"] = flags
    else:
        kwargs["start_new_session"] = True
    try:
        subprocess.Popen(cmd, **kwargs)
        return True, "Triggered"
    except Exception as exc:
        return False, str(exc)


class IdleAutoStopWatcher:
    """Stops a running Minecraft server after ``idle_shutdown_minutes`` with 0 players."""

    def __init__(
        self,
        mc_server: Any,
        *,
        cfg_loader: Callable[[], dict[str, Any]] | None = None,
        player_counter: Callable[[dict[str, Any]], int | None] | None = None,
        stop_launcher: Callable[[dict[str, Any]], tuple[bool, str]] | None = None,
        grace_seconds: float = DEFAULT_IDLE_GRACE_SECONDS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._mc_server = mc_server
        self._cfg_loader = cfg_loader
        self._player_counter = player_counter
        self._stop_launcher = stop_launcher or _default_spawn_idle_stop
        self._grace_seconds = max(0.0, float(grace_seconds))
        self._clock = clock or time.monotonic

        self._lock = threading.Lock()
        self._empty_since: float | None = None
        self._last_players: int | None = None
        self._last_trigger_ts: float = 0.0
        self._last_trigger_msg: str = ""
        self._last_error: str = ""

    def _load_cfg(self) -> dict[str, Any]:
        if self._cfg_loader is not None:
            return dict(self._cfg_loader())
        from utils.cluster_state import load_cluster_config
        return load_cluster_config()

    def _count_players(self, cfg: dict[str, Any]) -> int | None:
        if self._player_counter is not None:
            return self._player_counter(cfg)
        return query_mc_players_online(
            int(cfg.get("mc_port") or 25565),
            server_dir=cfg.get("server_dir"),
        )

    def _reset_empty(self, last_players: int | None = None) -> None:
        with self._lock:
            self._empty_since = None
            self._last_players = last_players

    def status(self) -> dict[str, Any]:
        try:
            cfg = self._load_cfg()
        except Exception:
            cfg = {}
        enabled = bool(cfg.get("idle_shutdown_enabled", DEFAULT_IDLE_SHUTDOWN_ENABLED))
        minutes = clamp_idle_minutes(cfg.get("idle_shutdown_minutes"))
        threshold = minutes * 60
        with self._lock:
            now = self._clock()
            empty_s = int(max(0.0, now - self._empty_since)) if self._empty_since is not None else 0
            rem_s = max(0, threshold - empty_s) if (enabled and self._empty_since is not None) else threshold
            return {
                "enabled": enabled,
                "minutes": minutes,
                "threshold_seconds": threshold,
                "empty_seconds": empty_s,
                "remaining_seconds": rem_s if enabled else None,
                "last_players": self._last_players,
                "last_trigger_msg": self._last_trigger_msg,
                "last_error": self._last_error,
            }

    def step(self) -> str:
        """Advance idle timer by one tick. Returns a short status token for tests/logging."""
        try:
            cfg = self._load_cfg()
        except Exception as exc:
            with self._lock:
                self._last_error = str(exc)
            return "cfg_error"

        if not bool(cfg.get("idle_shutdown_enabled", DEFAULT_IDLE_SHUTDOWN_ENABLED)):
            self._reset_empty(None)
            return "disabled"

        if self._mc_server is None or not self._mc_server.is_running():
            self._reset_empty(None)
            return "stopped"

        is_ready = bool(getattr(self._mc_server, "is_ready", lambda: False)())
        uptime_s = float(getattr(self._mc_server, "get_uptime_seconds", lambda: 0.0)())
        if not is_ready and uptime_s < self._grace_seconds:
            self._reset_empty(None)
            return "grace"

        players = self._count_players(cfg)
        if players is None:
            self._reset_empty(None)
            return "unknown"
        if players > 0:
            self._reset_empty(players)
            return "occupied"

        minutes = clamp_idle_minutes(cfg.get("idle_shutdown_minutes"))
        threshold = float(minutes * 60)
        now = self._clock()
        with self._lock:
            self._last_players = 0
            if self._empty_since is None:
                self._empty_since = now
                return "counting"
            elapsed = now - self._empty_since
            if elapsed < threshold:
                return "counting"
            if self._last_trigger_ts > 0 and (now - self._last_trigger_ts) < IDLE_TRIGGER_BACKOFF_SECONDS:
                return "backoff"

        # Final re-check immediately before shutdown to avoid racing a fresh join.
        confirm_players = self._count_players(cfg)
        if confirm_players is None or confirm_players > 0:
            self._reset_empty(confirm_players)
            return "aborted_active"

        with self._lock:
            self._last_trigger_ts = now
            self._empty_since = None
            self._last_trigger_msg = f"Auto-stopped after {minutes}m empty ({time.strftime('%H:%M:%S')})"

        ok, msg = self._stop_launcher(cfg)
        if not ok:
            with self._lock:
                self._last_error = f"Idle auto-stop failed: {msg}"
                self._last_trigger_ts = 0.0
            return "launch_failed"
        return "triggered"
