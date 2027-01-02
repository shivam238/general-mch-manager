from __future__ import annotations

import os
import platform
import re
import socket
import subprocess
import time
from pathlib import Path
from typing import Any

from utils.backup_manager import get_world_dirs


def _win_subprocess_kwargs() -> dict[str, Any]:
    if os.name == "nt":
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)}
    return {}


def _read_server_bind_ip(server_dir: str | Path) -> str:
    sp = Path(server_dir).expanduser() / "server.properties"
    if not sp.is_file():
        return ""
    try:
        for raw_ln in sp.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_ln.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            if k.strip() == "server-ip":
                return v.strip()
    except OSError:
        pass
    return ""


def _tcp_probe_hosts(server_dir: str | Path | None = None, host: str = "127.0.0.1") -> list[str]:
    hosts: list[str] = []
    if server_dir is not None and host in ("127.0.0.1", "localhost", ""):
        bind_ip = _read_server_bind_ip(server_dir)
        if bind_ip and bind_ip not in ("0.0.0.0", "::", "*"):
            hosts.append(bind_ip)
    if host and host not in hosts:
        hosts.append(host)
    if "127.0.0.1" not in hosts:
        hosts.append("127.0.0.1")
    return hosts


def is_port_listening_tcp(port: int, host: str = "127.0.0.1", *, server_dir: str | Path | None = None) -> bool:
    for probe_host in _tcp_probe_hosts(server_dir, host=host):
        if probe_host in ("127.0.0.1", "localhost"):
            try:
                from utils.wake_proxy import wake_proxy_is_holding_port
                if wake_proxy_is_holding_port(int(port)):
                    continue
            except Exception:
                pass
        try:
            with socket.create_connection((probe_host, int(port)), timeout=0.4):
                return True
        except OSError:
            continue
    return False


def is_port_listening_udp(port: int) -> bool:
    system = platform.system()
    if system == "Linux":
        try:
            r = subprocess.run(["ss", "-lun"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=3, check=False)
            for line in r.stdout.splitlines():
                if f":{port} " in line or line.rstrip().endswith(f":{port}"):
                    return True
            return False
        except Exception:
            return False
    if system == "Windows":
        try:
            import psutil
            for conn in psutil.net_connections(kind="udp"):
                if conn.laddr and int(getattr(conn.laddr, "port", 0)) == int(port):
                    return True
            return False
        except Exception:
            pass
        try:
            r = subprocess.run(["netstat", "-ano", "-p", "udp"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=4, check=False, **_win_subprocess_kwargs())
            needle = f":{port} "
            for line in r.stdout.splitlines():
                if needle in line or f":{port}\t" in line:
                    return True
            return False
        except Exception:
            return False
    return False


def pid_alive(pid: int | None) -> bool:
    if not pid or pid <= 0:
        return False
    system = platform.system()
    if system == "Windows":
        try:
            import psutil
            if psutil.pid_exists(pid):
                p = psutil.Process(pid)
                return p.is_running() and p.status() != psutil.STATUS_ZOMBIE
            return False
        except ImportError:
            pass
        try:
            r = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=4,
                check=False,
                **_win_subprocess_kwargs(),
            )
            import csv as _csv
            for row in _csv.reader(r.stdout.splitlines()):
                if len(row) >= 2 and str(row[1]).strip() == str(pid):
                    return True
            return False
        except Exception:
            return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False

    if system == "Linux":
        try:
            stat_txt = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
            rparen = stat_txt.rfind(")")
            if rparen != -1:
                after = stat_txt[rparen + 1 :].lstrip()
                if after and after[0] in ("Z", "X"):
                    return False
        except OSError:
            pass
    return True


def tmux_session_exists(session_name: str = "mc-cardboard") -> bool:
    if platform.system() == "Windows":
        return False
    try:
        r = subprocess.run(
            ["tmux", "has-session", "-t", f"={session_name}"],
            capture_output=True,
            timeout=3,
            check=False,
        )
        return r.returncode == 0
    except Exception:
        return False


def _win_long_path(path_str: str) -> str:
    """Resolve an existing Windows path (including mixed 8.3/long segments) to its long form."""
    try:
        import ctypes
        fn = ctypes.windll.kernel32.GetLongPathNameW
        fn.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint]
        fn.restype = ctypes.c_uint
        buf_len = fn(path_str, None, 0)
        if buf_len > 0:
            buf = ctypes.create_unicode_buffer(buf_len + 1)
            if fn(path_str, buf, buf_len + 1) > 0:
                return buf.value
    except Exception:
        pass
    return path_str


def _expand_win_short_paths(norm_cmd: str) -> str:
    """Expand Windows 8.3 short-path prefixes inside a forward-slash lowercase command line."""
    if os.name != "nt" or "~" not in norm_cmd:
        return norm_cmd

    def _replace_match(m: re.Match[str]) -> str:
        raw = m.group(0)
        if "~" not in raw:
            return raw
        parts = raw.split("/")
        # Find the longest existing prefix (handles trailing nonexistent jar/args)
        for end in range(len(parts), 1, -1):
            prefix = "/".join(parts[:end])
            if os.path.exists(prefix):
                expanded = _win_long_path(prefix).lower().replace("\\", "/").rstrip("/")
                suffix = "/".join(parts[end:])
                return f"{expanded}/{suffix}" if suffix else expanded
        return raw

    return re.sub(r'(?<=["\'])[a-z]:/[^"\']+|(?<![a-z0-9])[a-z]:/[^"\'\s]+', _replace_match, norm_cmd)


def _cmdline_matches_server_dir(cmd_lower: str, server_str: str) -> bool:
    """True when `server_str` appears as a full path/token boundary inside a command line."""
    if not server_str or not cmd_lower:
        return False
    norm_cmd = cmd_lower.replace("\\", "/")
    norm_srv = server_str.replace("\\", "/").rstrip("/")
    if not norm_srv:
        return False
    candidates = [norm_cmd]
    if os.name == "nt" and "~" in norm_cmd:
        expanded_cmd = _expand_win_short_paths(norm_cmd)
        if expanded_cmd != norm_cmd:
            candidates.append(expanded_cmd)
    if os.name == "nt" and "~" in norm_srv:
        srv_long = _win_long_path(norm_srv).lower().replace("\\", "/").rstrip("/")
        srv_list = [norm_srv] + ([srv_long] if srv_long != norm_srv else [])
    else:
        srv_list = [norm_srv]
    for cand_cmd in candidates:
        for cand_srv in srv_list:
            if re.search(rf'(?:^|[\s"\'=]){re.escape(cand_srv)}(?:$|[/\s"\'])', cand_cmd):
                return True
    return False


def _cmdline_matches_jar(cmd_lower: str, jar_low: str) -> bool:
    if not jar_low or not cmd_lower:
        return False
    return bool(re.search(rf'(?:^|[\s"\'/\\]){re.escape(jar_low)}(?:$|[\s"\'])', cmd_lower))


def _other_profile_server_strs(current_server_str: str) -> list[str]:
    out: list[str] = []
    try:
        from utils.cluster_state import list_server_profiles
        cur_norm = current_server_str.replace("\\", "/").rstrip("/")
        for prof in list_server_profiles():
            od = str((prof.get("config") or {}).get("server_dir") or "").strip()
            if not od:
                continue
            cand = str(Path(od).expanduser().resolve()).lower().replace("\\", "/").rstrip("/")
            if cand and cand != cur_norm and cand not in out:
                out.append(cand)
    except Exception:
        pass
    return out


def _matches_other_profile(cmd_lower: str, other_servers: list[str]) -> bool:
    return any(_cmdline_matches_server_dir(cmd_lower, other_s) for other_s in other_servers)


def find_minecraft_java_pids(server_dir: str | Path, server_jar: str = "fabric-server-launch.jar") -> list[int]:
    """Detect any live Java processes associated with server_dir or server_jar."""
    if not str(server_dir or "").strip():
        return []
    raw_server_str = str(Path(server_dir).expanduser().resolve())
    if os.name == "nt":
        raw_server_str = _win_long_path(raw_server_str)
    server_str = raw_server_str.lower().replace("\\", "/").rstrip("/")
    jar_low = str(server_jar or "").lower()
    other_servers = _other_profile_server_strs(server_str)
    pids: list[int] = []

    try:
        import psutil
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                name = str(proc.info.get("name") or "").lower()
                if "java" not in name:
                    continue
                raw_cwd = str(proc.cwd() or "")
                if os.name == "nt" and raw_cwd:
                    raw_cwd = _win_long_path(raw_cwd)
                cwd = raw_cwd.lower().replace("\\", "/").rstrip("/")
                cmd = " ".join(proc.cmdline() or []).lower()
                if server_str and (cwd == server_str or _cmdline_matches_server_dir(cmd, server_str)):
                    pids.append(int(proc.info["pid"]))
                elif not cwd and _cmdline_matches_jar(cmd, jar_low) and not _matches_other_profile(cmd, other_servers):
                    pids.append(int(proc.info["pid"]))
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        return sorted(set(pids))
    except ImportError:
        pass

    system = platform.system()
    if system == "Linux":
        proc_dir = Path("/proc")
        if proc_dir.is_dir():
            for entry in proc_dir.iterdir():
                if not entry.name.isdigit():
                    continue
                pid = int(entry.name)
                try:
                    comm = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip().lower()
                    if "java" not in comm:
                        continue
                    cmdline = (entry / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="replace").lower()
                    cwd = ""
                    try:
                        cwd = os.readlink(entry / "cwd").lower()
                    except OSError:
                        pass
                    if (server_str and (cwd == server_str or _cmdline_matches_server_dir(cmdline, server_str))) or (
                        not cwd and _cmdline_matches_jar(cmdline, jar_low) and not _matches_other_profile(cmdline, other_servers)
                    ):
                        pids.append(pid)
                except OSError:
                    continue
    elif system == "Windows":
        try:
            # Fast pre-check (~50ms): if no java.exe/javaw.exe is running at all, skip slow PowerShell spawn.
            tl = subprocess.run(
                ["tasklist", "/FI", "IMAGENAME eq java.exe", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=3,
                check=False,
                **_win_subprocess_kwargs(),
            )
            tlw = subprocess.run(
                ["tasklist", "/FI", "IMAGENAME eq javaw.exe", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=3,
                check=False,
                **_win_subprocess_kwargs(),
            )
            if "java.exe" not in tl.stdout.lower() and "javaw.exe" not in tlw.stdout.lower():
                return []

            ps = (
                "Get-CimInstance Win32_Process -Filter \"Name LIKE 'java%'\" | "
                "Select-Object ProcessId,CommandLine | ConvertTo-Json -Compress"
            )
            r = subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=6,
                check=False,
                **_win_subprocess_kwargs(),
            )
            import json
            raw = r.stdout.strip()
            if raw:
                rows = json.loads(raw)
                if isinstance(rows, dict):
                    rows = [rows]
                for row in rows:
                    cmd = str(row.get("CommandLine") or "").lower()
                    if (server_str and _cmdline_matches_server_dir(cmd, server_str)) or (
                        _cmdline_matches_jar(cmd, jar_low) and not _matches_other_profile(cmd, other_servers)
                    ):
                        pids.append(int(row["ProcessId"]))
        except Exception:
            pass
    return sorted(set(pids))


def read_runner_pid(server_dir: str | Path) -> int | None:
    if not str(server_dir or "").strip():
        return None
    p = Path(server_dir).expanduser() / ".mc-runner.pid"
    if not p.is_file() or p.is_symlink():
        return None
    try:
        val = int(p.read_text(encoding="utf-8", errors="replace").strip())
        return val if val > 0 else None
    except Exception:
        return None


def _runner_pid_matches_server(pid: int | None, server_dir: str | Path, server_jar: str) -> bool:
    """Verify a runner PID actually belongs to a Java/Minecraft process for this server (guards PID recycling)."""
    if not pid or not pid_alive(pid):
        return False
    srv_str = ""
    if str(server_dir or "").strip():
        raw_srv = str(Path(server_dir).expanduser().resolve())
        if os.name == "nt":
            raw_srv = _win_long_path(raw_srv)
        srv_str = raw_srv.lower().replace("\\", "/").rstrip("/")
    jar_low = str(server_jar or "").strip().lower()
    if platform.system() == "Linux":
        try:
            cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="replace").lower()
            try:
                cwd = os.readlink(f"/proc/{pid}/cwd").lower().rstrip("/")
                if cwd.endswith(" (deleted)"):
                    cwd = cwd[:-10].rstrip("/")
            except OSError:
                cwd = ""
            runner_markers = ("java", "mc_agent", "mc_cli", "mcserver", "minecraft", "start.sh", "run.sh")
            if any(m in cmdline for m in runner_markers) or (jar_low and jar_low in cmdline):
                if srv_str and (cwd == srv_str or _cmdline_matches_server_dir(cmdline, srv_str)):
                    return True
                if not cwd and jar_low and _cmdline_matches_jar(cmdline, jar_low):
                    return True
            return False
        except OSError:
            return False
    try:
        import psutil
        proc = psutil.Process(pid)
        name = str(proc.name() or "").lower()
        cmd = " ".join(proc.cmdline() or []).lower()
        raw_cwd = str(proc.cwd() or "")
        if os.name == "nt" and raw_cwd:
            raw_cwd = _win_long_path(raw_cwd)
        cwd = raw_cwd.lower().replace("\\", "/").rstrip("/")
        if "java" in name or "java" in cmd or (jar_low and jar_low in cmd):
            return bool(
                (srv_str and (cwd == srv_str or _cmdline_matches_server_dir(cmd, srv_str)))
                or (not cwd and jar_low and _cmdline_matches_jar(cmd, jar_low))
            )
        return False
    except Exception:
        # Without Linux /proc or psutil, fail closed only against obviously recycled non-java PIDs by falling back to java_pids/tcp_up.
        return False


def inspect_minecraft_runtime(
    server_dir: str | Path,
    *,
    server_jar: str = "fabric-server-launch.jar",
    tmux_session: str = "mc-cardboard",
    mc_port: int = 25565,
    vc_port: int = 24454,
) -> dict[str, Any]:
    pids = find_minecraft_java_pids(server_dir, server_jar=server_jar)
    tmux_up = tmux_session_exists(tmux_session) if platform.system() != "Windows" else False
    tcp_up = is_port_listening_tcp(mc_port, server_dir=server_dir)
    udp_up = is_port_listening_udp(vc_port)
    runner_pid = read_runner_pid(server_dir)
    runner_alive = _runner_pid_matches_server(runner_pid, server_dir, server_jar)
    if str(server_dir or "").strip():
        srv_p = Path(server_dir).expanduser()
        wdirs = get_world_dirs(srv_p)
        session_lock = any((srv_p / wd / "session.lock").exists() for wd in (wdirs or ["world"]))
    else:
        session_lock = False
    running = bool(pids or tmux_up or tcp_up or runner_alive)
    return {
        "running": running,
        "java_pids": pids,
        "tmux_session": tmux_up,
        "tcp_port_open": tcp_up,
        "udp_voicechat_open": udp_up,
        "runner_pid": runner_pid,
        "runner_alive": runner_alive,
        "session_lock_present": session_lock,
    }


def wait_for_minecraft_stopped(
    server_dir: str | Path,
    *,
    server_jar: str = "fabric-server-launch.jar",
    tmux_session: str = "mc-cardboard",
    mc_port: int = 25565,
    timeout_seconds: float = 180.0,
    poll_interval: float = 0.5,
) -> tuple[bool, dict[str, Any]]:
    """Block until Java process(es), tmux session, TCP port, and tracked runner PID have all exited."""
    deadline = time.monotonic() + max(0.2, float(timeout_seconds))
    last_state: dict[str, Any] = {}
    while time.monotonic() < deadline:
        last_state = inspect_minecraft_runtime(
            server_dir,
            server_jar=server_jar,
            tmux_session=tmux_session,
            mc_port=mc_port,
        )
        if not last_state["running"]:
            return True, last_state
        time.sleep(poll_interval)
    last_state = inspect_minecraft_runtime(
        server_dir,
        server_jar=server_jar,
        tmux_session=tmux_session,
        mc_port=mc_port,
    )
    return not last_state["running"], last_state
