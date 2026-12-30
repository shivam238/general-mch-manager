from __future__ import annotations

import json
import os
import platform
import re
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from utils.process_guard import is_port_listening_tcp, is_port_listening_udp


def get_lan_ipv4() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip or "127.0.0.1"
    except Exception:
        return "127.0.0.1"


def find_tailscale_exe() -> str | None:
    exe = shutil.which("tailscale")
    if exe:
        return exe
    for cand in (
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Tailscale" / "tailscale.exe",
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Tailscale" / "tailscale.exe",
    ):
        if cand.is_file():
            return str(cand)
    return None


_TS_CACHE_LOCK = threading.Lock()
_TS_CACHE_AT: float = 0.0
_TS_CACHE_EXE: str | None = None
_TS_CACHE_DATA: dict[str, Any] | None = None
_TS_CACHE_TTL_S: float = 3.0


def collect_tailscale_info(*, max_age_s: float = _TS_CACHE_TTL_S) -> dict[str, Any]:
    global _TS_CACHE_AT, _TS_CACHE_EXE, _TS_CACHE_DATA
    exe = find_tailscale_exe()
    now = time.monotonic()
    if max_age_s > 0:
        with _TS_CACHE_LOCK:
            if _TS_CACHE_DATA is not None and _TS_CACHE_EXE == exe and (now - _TS_CACHE_AT) < max_age_s:
                return dict(_TS_CACHE_DATA)
    info: dict[str, Any] = {
        "installed": False,
        "connected": False,
        "backend_state": "Unknown",
        "ipv4": "",
        "p2p_state": "Unverified",
        "p2p_detail": "No active peer verified",
        "peers": [],
    }
    if not exe:
        with _TS_CACHE_LOCK:
            _TS_CACHE_AT = now
            _TS_CACHE_EXE = exe
            _TS_CACHE_DATA = dict(info)
        return info
    info["installed"] = True
    try:
        kw = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)} if os.name == "nt" else {}
        r = subprocess.run(
            [exe, "status", "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=6,
            check=False,
            **kw,
        )
        if r.returncode != 0 or not (r.stdout or "").strip():
            with _TS_CACHE_LOCK:
                _TS_CACHE_AT = now
                _TS_CACHE_EXE = exe
                _TS_CACHE_DATA = dict(info)
            return info
        d = json.loads(r.stdout)
        state = str(d.get("BackendState") or "Unknown")
        info["backend_state"] = state
        self_node = d.get("Self") or {}
        ips = [ip for ip in (d.get("TailscaleIPs") or self_node.get("TailscaleIPs") or []) if "." in ip]
        info["ipv4"] = ips[0] if ips else ""
        info["online"] = bool(self_node.get("Online", True)) if self_node else (state == "Running")
        info["connected"] = (state == "Running" and bool(info["ipv4"]))

        direct_peers: list[str] = []
        relay_peers: list[str] = []
        peer_rows: list[str] = []
        for p in (d.get("Peer") or {}).values():
            p_name = str(p.get("HostName") or p.get("DNSName") or "peer").rstrip(".")
            p_ips = [ip for ip in (p.get("TailscaleIPs") or []) if "." in ip]
            p_ip = p_ips[0] if p_ips else "?"
            active = bool(p.get("Active"))
            cur = str(p.get("CurAddr") or "")
            relay = str(p.get("Relay") or "")
            if active and cur:
                path = f"Direct P2P ({cur})"
                direct_peers.append(f"{p_name} ({p_ip})")
            elif active and relay:
                path = f"DERP Relay ({relay})"
                relay_peers.append(f"{p_name} ({p_ip})")
            elif p.get("Online"):
                path = "Online/Idle"
            else:
                path = "Offline"
            peer_rows.append(f"{p_name} [{p_ip}]: {path}")
        info["peers"] = peer_rows
        if direct_peers:
            info["p2p_state"] = "Direct P2P"
            info["p2p_detail"] = ", ".join(direct_peers)
        elif relay_peers:
            info["p2p_state"] = "DERP Relay"
            info["p2p_detail"] = ", ".join(relay_peers)
    except Exception:
        pass
    with _TS_CACHE_LOCK:
        _TS_CACHE_AT = time.monotonic()
        _TS_CACHE_EXE = exe
        _TS_CACHE_DATA = dict(info)
    return info


def find_playit_exe(cfg: dict[str, Any]) -> str | None:
    prov = cfg.get("providers") or {}
    explicit = str(prov.get("playit_exe") or "").strip()
    if explicit and Path(explicit).is_file():
        return explicit
    on_path = shutil.which("playit") or shutil.which("playit.exe")
    if on_path:
        return on_path
    for cand in (
        Path.home() / ".local" / "bin" / "playit",
        Path("/usr/local/bin/playit"),
        Path("/usr/bin/playit"),
        Path(os.environ.get("LOCALAPPDATA", "")) / "mc-host-manager" / "bin" / "playit.exe",
        Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "playit_gg" / "playit.exe",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "playit_gg" / "playit.exe",
    ):
        if cand.is_file():
            return str(cand)
    return None


def has_systemd_playit() -> bool:
    if platform.system() != "Linux":
        return False
    selected = Path("/opt/playit/share/init/selected-manager")
    if selected.is_file():
        try:
            if selected.read_text(encoding="utf-8", errors="replace").strip() == "systemd":
                return True
        except Exception:
            pass
    return (
        Path("/usr/lib/systemd/system/playit.service").is_file()
        or Path("/etc/systemd/system/playit.service").is_file()
    )


def _systemd_playit_active() -> bool:
    try:
        r = subprocess.run(
            ["systemctl", "is-active", "--quiet", "playit.service"],
            timeout=5,
            check=False,
        )
        return r.returncode == 0
    except Exception:
        return False


def _query_systemd_playit_address(fallback: str = "") -> str:
    if shutil.which("playit"):
        try:
            r = subprocess.run(
                ["playit", "status"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                check=False,
            )
            m = re.search(r"([a-zA-Z0-9.-]+\.(?:ply\.gg|joinmc\.link)(?::\d+)?)", r.stdout or "")
            if m:
                return m.group(1)
        except Exception:
            pass
    log_path = Path("/var/log/playit/playit.log")
    try:
        if log_path.is_file():
            txt = log_path.read_text(encoding="utf-8", errors="replace")
            matches = re.findall(r"([a-zA-Z0-9.-]+\.(?:ply\.gg|joinmc\.link)(?::\d+)?)", txt)
            if matches:
                return matches[-1]
    except Exception:
        pass
    return fallback


class WindowsProviderManager:
    """Manages machine-local providers (Playit.gg CLI or Linux systemd service, Tailscale check, optional SSH relay)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.playit_proc: subprocess.Popen | None = None
        self.playit_address: str = ""
        self.relay_proc: subprocess.Popen | None = None
        self.active_providers: list[str] = []

    def start_playit(self, cfg: dict[str, Any]) -> tuple[bool, str]:
        prov = cfg.get("providers") or {}
        fallback_addr = str(prov.get("playit_address") or "").strip()

        if has_systemd_playit():
            if not _systemd_playit_active():
                try:
                    r = subprocess.run(
                        ["sudo", "-n", "systemctl", "start", "playit.service"],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        stdin=subprocess.DEVNULL,
                        timeout=15,
                        check=False,
                    )
                except Exception as e:
                    return False, f"Failed to start playit.service: {e}"
                if r.returncode != 0:
                    err = (r.stderr or r.stdout or "").strip()
                    if any(w in err.lower() for w in ("password", "authentication", "sudo")):
                        return False, "Needs sudo ('sudo systemctl start playit.service')"
                    return False, f"playit.service start failed: {err or f'exit {r.returncode}'}"
                for _ in range(20):
                    if _systemd_playit_active():
                        break
                    time.sleep(0.5)
                if not _systemd_playit_active():
                    return False, "playit.service did not reach active state within 10s."
            addr = _query_systemd_playit_address(fallback_addr)
            with self._lock:
                self.playit_address = addr
            return True, f"Playit service active ({addr or 'check playit status'})"

        with self._lock:
            if self.playit_proc is not None and self.playit_proc.poll() is None:
                return True, self.playit_address or fallback_addr or "Playit agent already running"

        exe = find_playit_exe(cfg)
        if not exe:
            return False, (
                "Playit.gg executable (playit) not found. Install Playit.gg or set providers.playit_exe in cluster_config.json."
            )

        secret_file = str(prov.get("playit_secret_path") or "").strip()
        cmd = [exe]
        if secret_file and Path(secret_file).is_file():
            cmd.extend(["--secret_path", secret_file])

        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                creationflags=creationflags,
            )
        except Exception as e:
            return False, f"Failed to launch playit.exe: {e}"

        with self._lock:
            self.playit_proc = proc
            self.playit_address = fallback_addr

        def _reader() -> None:
            if proc.stdout is None:
                return
            for line in proc.stdout:
                m = re.search(r"([a-zA-Z0-9.-]+\.(?:ply\.gg|joinmc\.link)(?::\d+)?)", line)
                if m:
                    with self._lock:
                        self.playit_address = m.group(1)
                if proc.poll() is not None:
                    break

        threading.Thread(target=_reader, daemon=True).start()
        time.sleep(1.5)
        if proc.poll() is not None:
            return False, f"Playit exited immediately (code {proc.returncode}). Run 'playit' once interactively to claim/link your agent."
        addr = self.playit_address or fallback_addr or "Check Playit dashboard / output"
        return True, f"Playit active ({addr})"

    def stop_playit(self) -> tuple[bool, str]:
        if has_systemd_playit() and _systemd_playit_active():
            try:
                r = subprocess.run(
                    ["sudo", "-n", "systemctl", "stop", "playit.service"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    stdin=subprocess.DEVNULL,
                    timeout=15,
                    check=False,
                )
                if r.returncode == 0:
                    return True, "playit.service stopped"
                return False, f"Could not stop playit.service: {(r.stderr or r.stdout or '').strip()}"
            except Exception as e:
                return False, f"Could not stop playit.service: {e}"
        with self._lock:
            proc = self.playit_proc
            self.playit_proc = None
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=8)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=4)
                except Exception:
                    return False, "Could not stop Playit process"
        return True, "Playit stopped"

    def start_relay(self, cfg: dict[str, Any]) -> tuple[bool, str]:
        """Optional scoped SSH reverse tunnel if configured locally (never shared across hosts)."""
        prov = cfg.get("providers") or {}
        relay = prov.get("relay_ssh") or {}
        if not relay or not relay.get("host") or not relay.get("key_path"):
            return False, (
                "Relay/Azure SSH not configured on this Windows host. "
                "Use Playit.gg or Tailscale, or configure a separate scoped relay_ssh in providers."
            )
        key_path = Path(str(relay["key_path"])).expanduser()
        if not key_path.is_file():
            return False, f"Relay SSH key not found: {key_path}"

        ssh_bin = shutil.which("ssh") or str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "OpenSSH" / "ssh.exe")
        if not Path(ssh_bin).is_file() and not shutil.which(ssh_bin):
            return False, "Windows OpenSSH client (ssh.exe) not found."

        mc_port = int(cfg.get("mc_port") or 25565)
        remote_target = f"{relay.get('user', 'azureuser')}@{relay['host']}"
        remote_port = int(relay.get("remote_port") or mc_port)
        cmd = [
            ssh_bin,
            "-i", str(key_path),
            "-o", "BatchMode=yes",
            "-o", "ExitOnForwardFailure=yes",
            "-o", "ServerAliveInterval=30",
            "-o", "ServerAliveCountMax=3",
            "-N",
            "-R", f"0.0.0.0:{remote_port}:127.0.0.1:{mc_port}",
            remote_target,
        ]
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                creationflags=creationflags,
            )
        except Exception as e:
            return False, f"Failed to start SSH relay: {e}"

        time.sleep(2.0)
        if proc.poll() is not None:
            err = (proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else "").strip()
            return False, f"SSH relay exited (code {proc.returncode}): {err}"

        with self._lock:
            self.relay_proc = proc
        return True, f"{relay['host']}:{remote_port}"

    def stop_relay(self) -> tuple[bool, str]:
        with self._lock:
            proc = self.relay_proc
            self.relay_proc = None
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=6)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        return True, "Relay stopped"

    def apply_providers(self, cfg: dict[str, Any], providers: list[str]) -> dict[str, Any]:
        results: dict[str, Any] = {}
        active: list[str] = []
        addresses: dict[str, str] = {
            "local": f"localhost:{int(cfg.get('mc_port') or 25565)}",
            "lan": f"{get_lan_ipv4()}:{int(cfg.get('mc_port') or 25565)}",
        }

        if "playit" in providers:
            ok, msg = self.start_playit(cfg)
            results["playit"] = {"ok": ok, "msg": msg}
            if ok:
                active.append("playit")
                if self.playit_address:
                    addresses["playit"] = self.playit_address
        else:
            self.stop_playit()

        if "tailscale" in providers:
            ts = collect_tailscale_info()
            ok = bool(ts.get("connected"))
            results["tailscale"] = {
                "ok": ok,
                "msg": f"Connected ({ts.get('ipv4')})" if ok else f"Tailscale unavailable ({ts.get('backend_state')})",
                "info": ts,
            }
            if ok:
                active.append("tailscale")
                mc_port = int(cfg.get("mc_port") or 25565)
                vc_port = int(cfg.get("voicechat_port") or 24454)
                addresses["tailscale"] = f"{ts['ipv4']}:{mc_port}"
                if is_port_listening_udp(vc_port):
                    addresses["voicechat_tailscale"] = f"{ts['ipv4']}:{vc_port} (UDP)"

        if "azure" in providers or "relay" in providers:
            ok, msg = self.start_relay(cfg)
            results["azure"] = {"ok": ok, "msg": msg}
            if ok:
                active.append("azure")
                addresses["azure"] = msg
        else:
            self.stop_relay()

        with self._lock:
            self.active_providers = active

        return {"results": results, "active_providers": active, "addresses": addresses}

    def stop_all(self) -> dict[str, Any]:
        p_ok, p_msg = self.stop_playit()
        r_ok, r_msg = self.stop_relay()
        with self._lock:
            self.active_providers = []
        return {"playit": {"ok": p_ok, "msg": p_msg}, "azure": {"ok": r_ok, "msg": r_msg}}

    def status_snapshot(self, cfg: dict[str, Any]) -> dict[str, Any]:
        ts = collect_tailscale_info()
        mc_port = int(cfg.get("mc_port") or 25565)
        vc_port = int(cfg.get("voicechat_port") or 24454)
        playit_running = (self.playit_proc is not None and self.playit_proc.poll() is None) or (
            has_systemd_playit() and _systemd_playit_active()
        )
        relay_running = self.relay_proc is not None and self.relay_proc.poll() is None
        return {
            "playit_running": playit_running,
            "playit_address": self.playit_address or (cfg.get("providers") or {}).get("playit_address", ""),
            "tailscale": ts,
            "relay_running": relay_running,
            "ports": {
                "tcp_mc": mc_port,
                "tcp_listening": is_port_listening_tcp(mc_port),
                "udp_voicechat": vc_port,
                "udp_listening": is_port_listening_udp(vc_port),
            },
        }
