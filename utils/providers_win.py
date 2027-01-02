from __future__ import annotations

import concurrent.futures
import json
import os
import platform
import random
import re
import shutil
import socket
import struct
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from utils.cluster_state import _read_json, get_cluster_state_dir, list_server_profiles
from utils.process_guard import inspect_minecraft_runtime, is_port_listening_tcp, is_port_listening_udp


def normalize_duckdns_domain(raw: str) -> tuple[str, str]:
    """Return (subdomain_label, full_duckdns_domain) or ('', '') when empty/invalid."""
    s = str(raw or "").strip().lower()
    if not s:
        return "", ""
    if s.endswith(".duckdns.org"):
        s = s[: -len(".duckdns.org")]
    s = s.strip(".")
    if not s or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s):
        return "", ""
    return s, f"{s}.duckdns.org"


def update_duckdns_record(domain: str, token: str, ip_addr: str, *, timeout: float = 3.5) -> tuple[bool, str]:
    """Best-effort DuckDNS A-record update; never raises."""
    sub, full_dom = normalize_duckdns_domain(domain)
    tok = str(token or "").strip()
    ip_s = str(ip_addr or "").strip()
    if not sub or not tok or not ip_s:
        return False, "Missing DuckDNS subdomain, token, or IPv4 address"
    url = "https://www.duckdns.org/update"
    params = {"domains": sub, "token": tok, "ip": ip_s}
    try:
        try:
            import requests as _req
            resp = _req.get(url, params=params, timeout=timeout)
            ok = resp.status_code == 200 and resp.text.strip().upper().startswith("OK")
            return ok, (
                f"Updated {full_dom} -> {ip_s}"
                if ok
                else f"DuckDNS returned HTTP {resp.status_code}: {resp.text.strip()[:80]}"
            )
        except ImportError:
            from urllib.parse import urlencode
            from urllib.request import urlopen
            full_url = f"{url}?{urlencode(params)}"
            with urlopen(full_url, timeout=timeout) as resp:
                txt = resp.read().decode("utf-8", errors="replace").strip()
                ok = resp.status == 200 and txt.upper().startswith("OK")
                return ok, (
                    f"Updated {full_dom} -> {ip_s}"
                    if ok
                    else f"DuckDNS returned HTTP {resp.status}: {txt[:80]}"
                )
    except Exception as exc:
        err_safe = str(exc)
        if tok:
            err_safe = err_safe.replace(tok, "***")
        err_safe = re.sub(r"([?&]token=)[^&\s\"']+", r"\1***", err_safe, flags=re.IGNORECASE)
        return False, f"DuckDNS update failed ({exc.__class__.__name__}): {err_safe}"


def sync_duckdns_for_active_host(
    cfg: dict[str, Any],
    providers: list[str],
    results: dict[str, Any],
    addresses: dict[str, str],
) -> None:
    """Update DuckDNS subdomain when active host exposes a fixed-port endpoint (Tailscale or Relay IP)."""
    sub, full_dom = normalize_duckdns_domain(str(cfg.get("duckdns_domain") or ""))
    tok = str(cfg.get("duckdns_token") or "").strip()
    if not sub or not tok or not providers:
        return

    mc_port = int(cfg.get("mc_port") or 25565)
    join_addr = full_dom if mc_port == 25565 else f"{full_dom}:{mc_port}"

    target_ip = ""
    source_lbl = ""
    if "tailscale" in providers and (results.get("tailscale") or {}).get("ok"):
        ts_info = (results["tailscale"].get("info") or {}) if isinstance(results["tailscale"], dict) else {}
        ts_ip = str(ts_info.get("ipv4") or "").strip()
        if ts_ip:
            target_ip = ts_ip
            source_lbl = "Tailscale"

    if not target_ip and ("azure" in providers or "relay" in providers) and (results.get("azure") or {}).get("ok"):
        raw_az = str(addresses.get("azure") or "").strip()
        az_host, _, az_port = raw_az.partition(":")
        if az_host and (not az_port or az_port == str(mc_port)):
            try:
                socket.inet_aton(az_host)
                target_ip = az_host
                source_lbl = "Azure Relay"
            except OSError:
                pass

    if not target_ip:
        results["duckdns"] = {
            "ok": False,
            "skipped": True,
            "msg": "Skipped (Playit uses dynamic port; enable Tailscale for constant domain)",
        }
        return

    ok, msg = update_duckdns_record(sub, tok, target_ip)
    results["duckdns"] = {"ok": ok, "msg": f"{msg} ({source_lbl})" if ok else msg}
    if ok:
        addresses["duckdns"] = join_addr


def get_lan_ipv4() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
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
    if explicit:
        exp_p = Path(explicit).expanduser()
        if exp_p.is_file():
            return str(exp_p)
    on_path = shutil.which("playit") or shutil.which("playit.exe")
    if on_path:
        return on_path
    candidates = [
        Path.home() / ".local" / "bin" / "playit",
        Path("/usr/local/bin/playit"),
        Path("/usr/bin/playit"),
    ]
    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app:
            candidates.append(Path(local_app) / "mc-host-manager" / "bin" / "playit.exe")
            candidates.append(Path(local_app) / "Programs" / "playit_gg" / "playit.exe")
        prog_files = os.environ.get("ProgramFiles", "").strip()
        if prog_files:
            candidates.append(Path(prog_files) / "playit_gg" / "playit.exe")
    for cand in candidates:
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


_PLAYIT_HOST_RE = re.compile(r"([a-zA-Z0-9.-]+\.(?:ply\.gg|joinmc\.link)(?::\d+)?)")
_PLAYIT_IP_PORT_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3}:\d{2,5})\b")
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_PLAYIT_DNS_CACHE_LOCK = threading.Lock()
_PLAYIT_DNS_CACHE: dict[str, tuple[float, dict[str, str]]] = {}


def _extract_playit_addr_from_text(text: str) -> str:
    m = _PLAYIT_HOST_RE.search(text or "")
    if m:
        return m.group(1)
    for m_ip in _PLAYIT_IP_PORT_RE.finditer(text or ""):
        cand = m_ip.group(1)
        ip_only = cand.split(":", 1)[0]
        if ip_only not in ("127.0.0.1", "0.0.0.0"):
            return cand
    return ""


def _dns_read_name(buf: bytes, off: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    end_off = off
    seen: set[int] = set()
    cur = off
    while cur < len(buf):
        if cur in seen:
            break
        seen.add(cur)
        ln = buf[cur]
        if ln == 0:
            if not jumped:
                end_off = cur + 1
            break
        if (ln & 0xC0) == 0xC0:
            if cur + 1 >= len(buf):
                break
            ptr = ((ln & 0x3F) << 8) | buf[cur + 1]
            if not jumped:
                end_off = cur + 2
            jumped = True
            cur = ptr
            continue
        cur += 1
        if cur + ln > len(buf):
            break
        labels.append(buf[cur : cur + ln].decode("ascii", errors="replace"))
        cur += ln
    return ".".join(labels), end_off


def _dns_nameservers() -> list[str]:
    servers: list[str] = []
    resolv = Path("/etc/resolv.conf")
    try:
        if resolv.is_file():
            for line in resolv.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if line.startswith("nameserver"):
                    parts = line.split()
                    if len(parts) >= 2 and ":" not in parts[1]:
                        servers.append(parts[1])
    except OSError:
        pass
    for pub in ("1.1.1.1", "8.8.8.8"):
        if pub not in servers:
            servers.append(pub)
    return servers[:3]


def _query_minecraft_srv_record(host: str, timeout: float = 0.8) -> tuple[int | None, str]:
    clean = host.strip().rstrip(".")
    if not clean or _IPV4_RE.match(clean):
        return None, ""
    qname = f"_minecraft._tcp.{clean}"
    wire_parts: list[bytes] = []
    for p in qname.split("."):
        if not p:
            continue
        enc = p.encode("ascii", errors="ignore")
        if not (1 <= len(enc) <= 63):
            return None, ""
        wire_parts.append(bytes([len(enc)]) + enc)
    wire_name = b"".join(wire_parts) + b"\x00"
    import secrets as _secrets
    txid = 1 + _secrets.randbelow(0xFFFF)
    pkt = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + wire_name + struct.pack("!HH", 33, 1)

    for ns in _dns_nameservers():
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(timeout)
            sock.sendto(pkt, (ns, 53))
            resp, _ = sock.recvfrom(2048)
        except OSError:
            continue
        finally:
            try:
                sock.close()
            except OSError:
                pass
        if len(resp) < 12:
            continue
        r_id, _flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", resp[:12])
        if r_id != txid or ancount <= 0:
            continue
        off = 12
        for _ in range(qdcount):
            _, off = _dns_read_name(resp, off)
            off += 4
        for _ in range(ancount):
            if off >= len(resp):
                break
            _, off = _dns_read_name(resp, off)
            if off + 10 > len(resp):
                break
            rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", resp[off : off + 10])
            off += 10
            if off + rdlength > len(resp):
                break
            if rtype == 33 and rdlength >= 7:
                _prio, _weight, srv_port = struct.unpack("!HHH", resp[off : off + 6])
                target, _ = _dns_read_name(resp, off + 6)
                if 1 <= srv_port <= 65535:
                    return srv_port, target.rstrip(".")
            off += rdlength
    return None, ""


def _resolve_ipv4_fast(host: str) -> str:
    clean = host.strip().rstrip(".")
    if not clean:
        return ""
    if _IPV4_RE.match(clean):
        return clean
    try:
        return socket.gethostbyname(clean)
    except OSError:
        return ""


def resolve_playit_join_endpoints(raw_addr: str, *, ttl_s: float = 120.0) -> dict[str, str]:
    """Return {'playit': '<host>:<port>', 'playit_ip': '<ipv4>:<port>'} via DNS SRV/A when available."""
    raw = str(raw_addr or "").strip()
    if not raw or " " in raw:
        return {"playit": raw, "playit_ip": ""}
    now = time.monotonic()
    with _PLAYIT_DNS_CACHE_LOCK:
        cached = _PLAYIT_DNS_CACHE.get(raw)
        if cached and (now - cached[0]) < ttl_s:
            return dict(cached[1])

    host = raw
    port_str = ""
    if ":" in raw and raw.rsplit(":", 1)[1].isdigit():
        host, port_str = raw.rsplit(":", 1)

    target_host = host
    if not port_str and not _IPV4_RE.match(host):
        srv_port, srv_target = _query_minecraft_srv_record(host)
        if srv_port:
            port_str = str(srv_port)
            if srv_target:
                target_host = srv_target

    display_playit = f"{host}:{port_str}" if port_str and ":" not in raw else raw
    ip_addr = ""
    if port_str:
        resolved_ip = _resolve_ipv4_fast(target_host) or _resolve_ipv4_fast(host)
        if resolved_ip and resolved_ip != host and not resolved_ip.startswith("127."):
            ip_addr = f"{resolved_ip}:{port_str}"
    elif _IPV4_RE.match(host):
        ip_addr = ""

    out = {"playit": display_playit, "playit_ip": ip_addr}
    with _PLAYIT_DNS_CACHE_LOCK:
        _PLAYIT_DNS_CACHE[raw] = (now, dict(out))
    return out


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
            hit = _extract_playit_addr_from_text(r.stdout or "")
            if hit:
                return hit
        except Exception:
            pass
    log_path = Path("/var/log/playit/playit.log")
    try:
        if log_path.is_file():
            with open(log_path, "rb") as lfh:
                lfh.seek(0, os.SEEK_END)
                sz = lfh.tell()
                lfh.seek(max(0, sz - 65536), os.SEEK_SET)
                txt = lfh.read().decode("utf-8", errors="replace")
            matches = _PLAYIT_HOST_RE.findall(txt)
            if matches:
                return matches[-1]
    except Exception:
        pass
    return fallback


def other_profiles_using_playit(exclude_state_dir: str | Path | None = None) -> bool:
    """Return True if another server profile on this host is actively running with Playit."""
    try:
        excl = Path(exclude_state_dir).expanduser().resolve() if exclude_state_dir else get_cluster_state_dir().resolve()
    except OSError:
        excl = None
    for item in list_server_profiles():
        sdir_raw = item.get("state_dir")
        if not sdir_raw:
            continue
        try:
            sdir = Path(sdir_raw).expanduser().resolve()
        except OSError:
            continue
        if excl is not None and sdir == excl:
            continue
        pcfg = item.get("config") or {}
        own = _read_json(sdir / "cluster_ownership.json")
        provs = [str(p).lower() for p in (own.get("active_providers") or [])]
        st_mc = str(own.get("mc_state") or "")
        if "playit" not in provs or st_mc not in ("running", "paused"):
            continue
        if st_mc == "paused":
            return True
        try:
            other_port = int(pcfg.get("mc_port") or 25565)
        except (TypeError, ValueError):
            other_port = 25565
        rt = inspect_minecraft_runtime(
            str(pcfg.get("server_dir") or ""),
            server_jar=str(pcfg.get("server_jar") or "fabric-server-launch.jar"),
            tmux_session=str(pcfg.get("tmux_session") or ""),
            mc_port=other_port,
        )
        if rt.get("running"):
            return True
    return False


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
        if secret_file:
            sec_p = Path(secret_file).expanduser()
            if sec_p.is_file():
                cmd.extend(["--secret_path", str(sec_p)])

        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        with self._lock:
            if self.playit_proc is not None and self.playit_proc.poll() is None:
                return True, self.playit_address or fallback_addr or "Playit agent already running"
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
            self.playit_proc = proc
            self.playit_address = fallback_addr

        def _reader() -> None:
            if proc.stdout is None:
                return
            try:
                for line in proc.stdout:
                    hit = _extract_playit_addr_from_text(line)
                    if hit:
                        with self._lock:
                            if self.playit_proc is proc:
                                self.playit_address = hit
                    if proc.poll() is not None:
                        break
            except Exception:
                pass
            finally:
                try:
                    proc.stdout.close()
                except Exception:
                    pass

        threading.Thread(target=_reader, daemon=True).start()
        time.sleep(1.5)
        if proc.poll() is not None:
            with self._lock:
                if self.playit_proc is proc:
                    self.playit_proc = None
            return False, f"Playit exited immediately (code {proc.returncode}). Run 'playit' once interactively to claim/link your agent."
        with self._lock:
            addr = self.playit_address or fallback_addr or "Check Playit dashboard / output"
        return True, f"Playit active ({addr})"

    def stop_playit(self, *, keep_if_shared: bool = True, exclude_state_dir: str | Path | None = None) -> tuple[bool, str]:
        if has_systemd_playit() and _systemd_playit_active():
            if keep_if_shared and other_profiles_using_playit(exclude_state_dir=exclude_state_dir):
                return True, "playit.service kept active (used by another running profile)"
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
                    with self._lock:
                        self.playit_address = ""
                    return True, "playit.service stopped"
                return False, f"Could not stop playit.service: {(r.stderr or r.stdout or '').strip()}"
            except Exception as e:
                return False, f"Could not stop playit.service: {e}"
        with self._lock:
            proc = self.playit_proc
            self.playit_proc = None
            self.playit_address = ""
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

        try:
            mc_port = int(cfg.get("mc_port") or 25565)
        except (TypeError, ValueError):
            return False, f"Invalid mc_port for relay: {cfg.get('mc_port')!r}"
        if not (1 <= mc_port <= 65535):
            return False, f"Out-of-range mc_port for relay: {mc_port}"
        relay_host = str(relay["host"]).strip()
        relay_user = str(relay.get("user") or "azureuser").strip()
        if not relay_host or relay_host.startswith("-") or any(ch.isspace() for ch in relay_host):
            return False, f"Invalid relay_ssh host: {relay_host!r}"
        if not relay_user or relay_user.startswith("-") or any(ch.isspace() for ch in relay_user):
            return False, f"Invalid relay_ssh user: {relay_user!r}"
        remote_target = f"{relay_user}@{relay_host}"
        try:
            remote_port = int(relay.get("remote_port") or mc_port)
        except (TypeError, ValueError):
            return False, f"Invalid relay_ssh remote_port: {relay.get('remote_port')!r}"
        if not (1 <= remote_port <= 65535):
            return False, f"Out-of-range relay_ssh remote_port: {remote_port}"
        with self._lock:
            if self.relay_proc is not None and self.relay_proc.poll() is None:
                return True, f"{relay_host}:{remote_port}"

        ssh_bin = shutil.which("ssh") or str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "OpenSSH" / "ssh.exe")
        if not Path(ssh_bin).is_file() and not shutil.which(ssh_bin):
            return False, "Windows OpenSSH client (ssh.exe) not found."

        cmd = [
            ssh_bin,
            "-i", str(key_path),
            "-o", "BatchMode=yes",
            "-o", "ExitOnForwardFailure=yes",
            "-o", "ServerAliveInterval=30",
            "-o", "ServerAliveCountMax=3",
            "-N",
            "-R", f"0.0.0.0:{remote_port}:127.0.0.1:{mc_port}",
            "--",
            remote_target,
        ]
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        with self._lock:
            if self.relay_proc is not None and self.relay_proc.poll() is None:
                return True, f"{relay_host}:{remote_port}"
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
            self.relay_proc = proc

        from collections import deque
        stderr_tail: deque[str] = deque(maxlen=25)

        def _drain_relay_stderr() -> None:
            if proc.stderr is None:
                return
            try:
                for raw_ln in iter(proc.stderr.readline, b""):
                    stderr_tail.append(raw_ln.decode("utf-8", errors="replace").rstrip())
                    if proc.poll() is not None and not raw_ln:
                        break
            except Exception:
                pass
            finally:
                try:
                    proc.stderr.close()
                except Exception:
                    pass

        err_th = threading.Thread(target=_drain_relay_stderr, daemon=True)
        err_th.start()
        time.sleep(2.0)
        if proc.poll() is not None:
            err_th.join(timeout=1.0)
            with self._lock:
                if self.relay_proc is proc:
                    self.relay_proc = None
            err = "\n".join(stderr_tail).strip()
            return False, f"SSH relay exited (code {proc.returncode}): {err}"

        with self._lock:
            if self.relay_proc is not proc:
                return False, "SSH relay start cancelled by stop request."
        return True, f"{relay_host}:{remote_port}"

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
                    proc.wait(timeout=4)
                except Exception:
                    return False, "Could not stop Relay process"
        return True, "Relay stopped"

    def apply_providers(self, cfg: dict[str, Any], providers: list[str]) -> dict[str, Any]:
        results: dict[str, Any] = {}
        active: list[str] = []
        addresses: dict[str, str] = {
            "local": f"localhost:{int(cfg.get('mc_port') or 25565)}",
            "lan": f"{get_lan_ipv4()}:{int(cfg.get('mc_port') or 25565)}",
        }
        want_playit = "playit" in providers
        want_tailscale = "tailscale" in providers
        want_relay = ("azure" in providers or "relay" in providers)

        def _do_playit() -> tuple[bool, str, str]:
            if want_playit:
                ok, msg = self.start_playit(cfg)
                with self._lock:
                    cur_addr = self.playit_address
                return ok, msg, cur_addr
            return self.stop_playit() + ("",)

        def _do_relay() -> tuple[bool, str]:
            if want_relay:
                return self.start_relay(cfg)
            return self.stop_relay()

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            fut_playit = pool.submit(_do_playit)
            fut_relay = pool.submit(_do_relay)
            fut_ts = pool.submit(collect_tailscale_info) if want_tailscale else None

            pl_ok, pl_msg, pl_addr = fut_playit.result()
            rl_ok, rl_msg = fut_relay.result()
            ts = fut_ts.result() if fut_ts is not None else None

        if want_playit:
            results["playit"] = {"ok": pl_ok, "msg": pl_msg}
            if pl_ok:
                active.append("playit")
                if pl_addr:
                    ep_pl = resolve_playit_join_endpoints(pl_addr)
                    addresses["playit"] = ep_pl["playit"] or pl_addr
                    if ep_pl.get("playit_ip"):
                        addresses["playit_ip"] = ep_pl["playit_ip"]

        if want_tailscale and ts is not None:
            ok = bool(ts.get("connected"))
            results["tailscale"] = {
                "ok": ok,
                "msg": f"Connected ({ts.get('ipv4')})" if ok else f"Tailscale unavailable ({ts.get('backend_state')})",
                "info": ts,
            }
            if ok:
                active.append("tailscale")
                mc_port = int(cfg.get("mc_port") or 25565)
                vc_port = 0 if str(cfg.get("voicechat_port")) == "0" else int(cfg.get("voicechat_port") or 24454)
                addresses["tailscale"] = f"{ts['ipv4']}:{mc_port}"
                if vc_port > 0 and is_port_listening_udp(vc_port):
                    addresses["voicechat_tailscale"] = f"{ts['ipv4']}:{vc_port} (UDP)"

        if want_relay:
            results["azure"] = {"ok": rl_ok, "msg": rl_msg}
            if rl_ok:
                active.append("azure")
                addresses["azure"] = rl_msg

        sync_duckdns_for_active_host(cfg, providers, results, addresses)

        with self._lock:
            self.active_providers = active

        return {"results": results, "active_providers": active, "addresses": addresses}

    def stop_all(self) -> dict[str, Any]:
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            fut_p = pool.submit(self.stop_playit)
            fut_r = pool.submit(self.stop_relay)
            p_ok, p_msg = fut_p.result()
            r_ok, r_msg = fut_r.result()
        with self._lock:
            self.active_providers = []
        return {"playit": {"ok": p_ok, "msg": p_msg}, "azure": {"ok": r_ok, "msg": r_msg}}

    def status_snapshot(self, cfg: dict[str, Any]) -> dict[str, Any]:
        ts = collect_tailscale_info()
        mc_port = int(cfg.get("mc_port") or 25565)
        vc_port = 0 if str(cfg.get("voicechat_port")) == "0" else int(cfg.get("voicechat_port") or 24454)
        with self._lock:
            pl_proc = self.playit_proc
            pl_addr = self.playit_address
            rl_proc = self.relay_proc
        playit_running = (pl_proc is not None and pl_proc.poll() is None) or (
            has_systemd_playit() and _systemd_playit_active()
        )
        relay_running = rl_proc is not None and rl_proc.poll() is None
        return {
            "playit_running": playit_running,
            "playit_address": pl_addr or (cfg.get("providers") or {}).get("playit_address", ""),
            "tailscale": ts,
            "relay_running": relay_running,
            "ports": {
                "tcp_mc": mc_port,
                "tcp_listening": is_port_listening_tcp(mc_port, server_dir=cfg.get("server_dir")),
                "udp_voicechat": vc_port,
                "udp_listening": (vc_port > 0 and is_port_listening_udp(vc_port)),
            },
        }
