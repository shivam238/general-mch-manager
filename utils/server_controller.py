from pathlib import Path
from typing import Any, Optional
import os
import platform
import re
import shlex
import shutil
import signal
import subprocess
import threading
import time
from collections import deque

class ServerController:
    def __init__(self):
        self.proc: Optional[subprocess.Popen] = None
        self.logs = deque(maxlen=500)
        self.log_lock = threading.Lock()
        self.state_lock = threading.Lock()
        self.started_at: Optional[float] = None
        self.ready = False
        self.online_players: set[str] = set()
        self.player_stats: dict[str, dict] = {}

    READY_PATTERNS = (
        re.compile(r"Done \([0-9.]+s\)!", re.IGNORECASE),
        re.compile(r"For help, type \"help\"", re.IGNORECASE),
        re.compile(r"RCON running on", re.IGNORECASE),
        re.compile(r"Listening on .+?:[0-9]{2,5}", re.IGNORECASE),
        re.compile(r"Thread RCON Listener started", re.IGNORECASE),
    )
    JOIN_PATTERN = re.compile(r"^(?:\[[^\]]*\]\s*)+:\s+([A-Za-z0-9_]{1,32}) joined the game\s*$", re.IGNORECASE)
    LEAVE_PATTERN = re.compile(r"^(?:\[[^\]]*\]\s*)+:\s+([A-Za-z0-9_]{1,32}) left the game\s*$", re.IGNORECASE)
    LIST_PATTERN = re.compile(r"^(?:\[[^\]]*\]\s*)+:\s+There are (\d+) of a max .* players online(?::\s*(.*))?$", re.IGNORECASE)
    NBT_PATTERN = re.compile(r"^(?:\[[^\]]*\]\s*)+:\s+([A-Za-z0-9_]{1,32}) has the following entity data: \{(.+)\}\s*$", re.IGNORECASE)
    FATAL_START_PATTERNS = (
        re.compile(r"not recognized as an internal or external command", re.IGNORECASE),
        re.compile(r"unable to access jarfile", re.IGNORECASE),
        re.compile(r"unsupportedclassversionerror", re.IGNORECASE),
        re.compile(r"invalid maximum heap size", re.IGNORECASE),
        re.compile(r"could not reserve enough space", re.IGNORECASE),
        re.compile(r"could not find or load main class", re.IGNORECASE),
        re.compile(r"failed to load datapacks, can't proceed", re.IGNORECASE),
    )

    def is_running(self):
        return self.proc is not None and self.proc.poll() is None

    @staticmethod
    def _split_windows_args(raw_args: str) -> list[str]:
        """Parse Windows command-line style JVM arguments (preserves backslashes, handles quotes/spaces)."""
        s = str(raw_args or "")
        args: list[str] = []
        i = 0
        n = len(s)
        while i < n:
            while i < n and s[i] in " \t\r\n":
                i += 1
            if i >= n:
                break
            buf: list[str] = []
            in_quotes = False
            while i < n:
                ch = s[i]
                if not in_quotes and ch in " \t\r\n":
                    break
                if ch == "\\":
                    bs_start = i
                    while i < n and s[i] == "\\":
                        i += 1
                    bs_count = i - bs_start
                    if i < n and s[i] == '"':
                        buf.append("\\" * (bs_count // 2))
                        if bs_count % 2 == 1:
                            buf.append('"')
                            i += 1
                        else:
                            in_quotes = not in_quotes
                            i += 1
                    else:
                        buf.append("\\" * bs_count)
                    continue
                if ch == '"':
                    in_quotes = not in_quotes
                    i += 1
                    continue
                buf.append(ch)
                i += 1
            args.append("".join(buf))
        return args

    @classmethod
    def _split_java_args(cls, java_args: str, *, system: str | None = None) -> list[str]:
        raw = str(java_args or "")
        if not raw.strip():
            return []
        target_sys = system if system is not None else platform.system()
        if target_sys == "Windows":
            return cls._split_windows_args(raw)
        try:
            return shlex.split(raw)
        except ValueError:
            return raw.split()

    def start(self, server_dir, jar_name, java_args, shared_dir=None, java_bin=""):
        if self.is_running(): return False, "Already running"
        
        server_path = Path(server_dir)
        eula_file = server_path / "eula.txt"
        if not eula_file.is_file():
            return False, "Minecraft EULA has not been accepted yet (missing eula.txt). Review https://aka.ms/MinecraftEULA and set eula=true in eula.txt."
        try:
            for ln in eula_file.read_text(encoding="utf-8", errors="replace").splitlines():
                if re.match(r"^\s*eula\s*=\s*false\s*(?:#.*)?$", ln, re.IGNORECASE):
                    return False, "Minecraft EULA is set to false in eula.txt (review https://aka.ms/MinecraftEULA and set eula=true)."
        except OSError:
            pass

        run_sh = server_path / "run.sh"
        start_sh = server_path / "start.sh"
        run_bat = server_path / "run.bat"
        start_bat = server_path / "start.bat"

        cmd: list[str]
        system = platform.system()
        env = self._build_process_env(java_bin=java_bin)
        use_start_bat = system == "Windows" and start_bat.exists()
        use_start_sh = system != "Windows" and start_sh.exists()
        if use_start_bat and self._managed_script_jar_missing(start_bat, server_path, is_bat=True):
            use_start_bat = False
        if use_start_sh and self._managed_script_jar_missing(start_sh, server_path, is_bat=False):
            use_start_sh = False

        explicit_jar = str(jar_name or "").strip()
        explicit_jar_exists = bool(explicit_jar and (server_path / explicit_jar).is_file())
        args_name = "win_args.txt" if system == "Windows" else "unix_args.txt"
        mod_args_found = [] if explicit_jar_exists else sorted({
            p for pat in (
                "libraries/net/neoforged/neoforge/*/",
                "libraries/net/minecraftforge/forge/*/",
            )
            for p in server_path.glob(pat + args_name)
            if p.is_file()
        })

        if use_start_bat:
            cmd = ["cmd", "/d", "/s", "/c", "call", "start.bat"]
        elif use_start_sh:
            cmd = ["bash", "start.sh"]
        elif len(mod_args_found) > 1:
            found_list = ", ".join(p.relative_to(server_path).as_posix() for p in mod_args_found[:4])
            return False, f"Multiple Forge/NeoForge versions found ({found_list}). Remove old version folders under libraries/ first."
        elif len(mod_args_found) == 1:
            resolved_java = self._resolve_java_binary(java_bin=java_bin)
            parsed_args = self._split_java_args(java_args, system=system)
            jvm_arg_file = ["@user_jvm_args.txt"] if (server_path / "user_jvm_args.txt").is_file() else []
            rel_args = mod_args_found[0].relative_to(server_path).as_posix()
            cmd = [resolved_java] + parsed_args + jvm_arg_file + [f"@{rel_args}", "nogui"]
        elif system == "Windows" and run_bat.exists():
            cmd = ["cmd", "/d", "/s", "/c", "call", "run.bat", "nogui"]
        elif run_sh.exists() and system != "Windows":
            cmd = ["bash", "run.sh", "nogui"]
        else:
            jar_file = self._resolve_server_jar(server_path, jar_name)
            if jar_file is None:
                return False, f"Server jar not found in {server_path}. Set correct 'server_jar' in Options."
            resolved_java = self._resolve_java_binary(java_bin=java_bin)
            parsed_args = self._split_java_args(java_args, system=system)
            cmd = [resolved_java] + parsed_args + ["-jar", jar_file.name, "nogui"]

        try:
            with self.state_lock:
                self.ready = False
                self.started_at = time.time()
                self.online_players.clear()
                self.player_stats.clear()
            with self.log_lock:
                self.logs.clear()
            
            # Process-group isolation ensures force-kill cleans up wrapper children (e.g. run.sh/start.bat -> java)
            popen_kwargs: dict[str, Any] = {}
            if system == "Windows":
                popen_kwargs["creationflags"] = 0x08000000 | 0x00000200  # CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
            else:
                popen_kwargs["start_new_session"] = True

            self.proc = subprocess.Popen(
                cmd, cwd=str(server_path),
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                encoding="utf-8", errors="replace", bufsize=1, env=env, **popen_kwargs
            )
            
            proc = self.proc
            def reader():
                if proc is not None and (stdout := proc.stdout) is not None:
                    for line in stdout:
                        line = line.rstrip()
                        with self.state_lock:
                            if not self.ready and any(p.search(line) for p in self.READY_PATTERNS):
                                self.ready = True
                        self._update_player_tracking(line)
                        with self.log_lock:
                            self.logs.append(line)
            
            threading.Thread(target=reader, daemon=True).start()

            failed, fail_msg = self._check_immediate_exit(proc)
            if failed:
                return False, fail_msg

            if shared_dir:
                def log_sync_worker():
                    shared_path = Path(shared_dir)
                    console_file = shared_path / ".remote_console.json"
                    is_windows = platform.system() == "Windows"
                    sync_interval = 5.0 if is_windows else 2.0  # Longer interval on Windows to reduce file lock contention
                    last_lines = None
                    while self.is_running():
                        try:
                            lines = self.get_logs(100)
                            # Skip write if no new lines to reduce file I/O
                            if lines == last_lines:
                                time.sleep(sync_interval)
                                continue
                            last_lines = lines
                            import json
                            # Retry loop to handle Windows file lock contention with Syncthing
                            max_retries = 3 if is_windows else 2
                            for attempt in range(max_retries):
                                tmp_console = console_file.with_name(f".remote_console.tmp.{os.getpid()}")
                                try:
                                    with open(str(tmp_console), "w", encoding="utf-8", errors="replace") as f:
                                        # Use compact JSON (no indent) to reduce file size and write time
                                        json.dump({"logs": lines}, f, ensure_ascii=False, separators=(',', ':'))
                                    os.replace(tmp_console, console_file)
                                    break
                                except (PermissionError, OSError):
                                    try:
                                        tmp_console.unlink(missing_ok=True)
                                    except OSError:
                                        pass
                                    if attempt < max_retries - 1:
                                        time.sleep(0.2 if is_windows else 0.1)
                        except Exception:
                            pass
                        time.sleep(sync_interval)
                threading.Thread(target=log_sync_worker, daemon=True).start()

            return True, "Server started"
        except Exception as e:
            self._mark_failed_start()
            return False, str(e)

    @staticmethod
    def _java_major_version(bin_path: str) -> int:
        try:
            kwargs: dict[str, Any] = {"capture_output": True, "text": True, "timeout": 3}
            if platform.system() == "Windows":
                kwargs["creationflags"] = 0x08000000
            res = subprocess.run([bin_path, "-version"], **kwargs)
            out = f"{res.stderr or ''}\n{res.stdout or ''}"
            m = re.search(r'version\s+"(\d+)(?:\.(\d+))?', out)
            if not m:
                m = re.search(r"\bopenjdk\s+(\d+)", out, re.IGNORECASE)
            if not m:
                return 0
            first = int(m.group(1))
            if first == 1 and m.lastindex and m.lastindex >= 2 and m.group(2):
                return int(m.group(2))
            return first
        except Exception:
            return 0

    @classmethod
    def _discover_java_binary(cls) -> str:
        candidates: list[str] = []
        seen: set[str] = set()

        def _add(p: Path | str | None) -> None:
            if not p:
                return
            s = str(p).strip()
            if not s or s in seen:
                return
            seen.add(s)
            if Path(s).is_file():
                candidates.append(s)

        exe_name = "java.exe" if platform.system() == "Windows" else "java"
        java_home = os.environ.get("JAVA_HOME", "").strip()
        if java_home:
            _add(Path(java_home) / "bin" / exe_name)
        which_java = shutil.which("java")
        if which_java:
            _add(which_java)

        search_roots: list[Path] = []
        if platform.system() == "Windows":
            for env_var in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
                base = os.environ.get(env_var, "").strip()
                if not base:
                    continue
                for vendor in (
                    "Eclipse Adoptium",
                    "Microsoft",
                    "Java",
                    "BellSoft",
                    "Amazon Corretto",
                    "Zulu",
                    "Programs/Eclipse Adoptium",
                ):
                    search_roots.append(Path(base) / vendor)
            search_roots.append(Path.home() / ".jdks")
            for root in search_roots:
                if root.is_dir():
                    for p in sorted(root.glob(f"*/bin/{exe_name}"), reverse=True):
                        _add(p)
        else:
            for root in (
                Path("/usr/lib/jvm"),
                Path("/usr/java"),
                Path.home() / ".sdkman/candidates/java",
                Path.home() / ".jdks",
            ):
                if root.is_dir():
                    for p in sorted(root.glob(f"*/bin/{exe_name}"), reverse=True):
                        _add(p)
            mac_jvm = Path("/Library/Java/JavaVirtualMachines")
            if mac_jvm.is_dir():
                for p in sorted(mac_jvm.glob(f"*/Contents/Home/bin/{exe_name}"), reverse=True):
                    _add(p)

        best_path = ""
        best_ver = -1
        for cand in candidates:
            ver = cls._java_major_version(cand)
            if ver > best_ver:
                best_ver = ver
                best_path = cand
        return best_path or which_java or "java"

    @classmethod
    def _resolve_java_binary(cls, java_bin: str = "") -> str:
        explicit = str(java_bin or "").strip()
        if explicit:
            p = Path(explicit).expanduser()
            if p.is_file():
                return str(p)
            return explicit
        return cls._discover_java_binary()

    @staticmethod
    def _terminate_process_tree(proc: subprocess.Popen, *, force: bool = False) -> None:
        """Terminate/kill proc and any spawned child processes (e.g. wrapper script -> java)."""
        if proc.poll() is not None:
            return
        if platform.system() == "Windows":
            if force:
                try:
                    subprocess.run(
                        ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                        capture_output=True,
                        timeout=10,
                        creationflags=0x08000000,
                    )
                except Exception:
                    pass
                if proc.poll() is None:
                    proc.kill()
            else:
                proc.terminate()
            return
        sig = signal.SIGKILL if force else signal.SIGTERM
        try:
            pgid = os.getpgid(proc.pid)
            os.killpg(pgid, sig)
        except Exception:
            if force:
                proc.kill()
            else:
                proc.terminate()

    def _build_process_env(self, java_bin: str = "") -> dict[str, str]:
        env = os.environ.copy()
        resolved = self._resolve_java_binary(java_bin=java_bin)
        if resolved == "java":
            return env

        java_path = Path(resolved)
        java_dir = java_path.parent
        if not java_dir:
            return env

        env["PATH"] = str(java_dir) + os.pathsep + env.get("PATH", "")
        if java_dir.name.lower() == "bin":
            env.setdefault("JAVA_HOME", str(java_dir.parent))
        return env

    def _check_immediate_exit(self, proc: subprocess.Popen, wait_seconds: float = 2.0) -> tuple[bool, str]:
        deadline = time.time() + wait_seconds
        while time.time() < deadline:
            fatal_msg = self._fatal_start_log_message()
            if fatal_msg:
                try:
                    self._terminate_process_tree(proc, force=False)
                    proc.wait(timeout=2)
                except Exception:
                    try:
                        self._terminate_process_tree(proc, force=True)
                        proc.wait(timeout=3)
                    except Exception:
                        pass
                self._mark_failed_start()
                return True, fatal_msg

            code = proc.poll()
            if code is None:
                time.sleep(0.05)
                continue

            time.sleep(0.1)
            tail = self._recent_logs()
            self._mark_failed_start()
            detail = "\n".join(tail).strip()
            if detail:
                return True, f"Server exited immediately (code {code}). Last log:\n{detail}"
            return True, f"Server exited immediately (code {code}). Check your server jar/start script."
        return False, ""

    def _recent_logs(self) -> list[str]:
        with self.log_lock:
            return list(self.logs)[-8:]

    def _fatal_start_log_message(self) -> str:
        tail = self._recent_logs()
        if not tail:
            return ""
        for line in tail:
            if any(p.search(line) for p in self.FATAL_START_PATTERNS):
                return "Server startup failed. Last log:\n" + "\n".join(tail).strip()
        return ""

    def _mark_failed_start(self) -> None:
        self.proc = None
        with self.state_lock:
            self.ready = False
            self.started_at = None
            self.online_players.clear()
            self.player_stats.clear()

    @staticmethod
    def _managed_script_jar_missing(script_path: Path, server_path: Path, *, is_bat: bool) -> bool:
        """True if script_path is PassMyWorld-managed and its referenced JAR does not exist in server_path."""
        try:
            content = script_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False
        marker = "REM passmyworld-managed" if is_bat else "# passmyworld-managed"
        is_managed = marker in content or (
            "MIN_RAM" in content
            and "MAX_RAM" in content
            and "-XX:+UseG1GC -jar " in content
            and " nogui" in content
        )
        if not is_managed:
            return False
        m = re.search(r'-jar\s+(?:"([^"]+)"|\'([^\']+)\'|(\S+))', content)
        if not m:
            return False
        ref_jar = (m.group(1) or m.group(2) or m.group(3) or "").strip()
        if is_bat:
            ref_jar = ref_jar.replace("%%", "%")
        if not ref_jar or (not is_bat and "$" in ref_jar) or (is_bat and "%" in ref_jar):
            return False
        return not (server_path / ref_jar).is_file()

    @staticmethod
    def _resolve_server_jar(server_path: Path, jar_name: str) -> Optional[Path]:
        direct = server_path / str(jar_name).strip()
        if direct.exists() and direct.is_file():
            return direct

        jars = sorted(
            [p for p in server_path.glob("*.jar") if p.is_file() and "installer" not in p.name.lower()],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        if not jars:
            return None

        preferred_names = (
            "fabric-server-launch.jar",
            "quilt-server-launch.jar",
            "paper",
            "purpur",
            "folia",
            "pufferfish",
            "leaves",
            "leaf",
            "quilt",
            "neoforge",
            "forge",
            "mohist",
            "arclight",
            "catserver",
            "magma",
            "banner",
            "sponge",
            "spigot",
            "server.jar",
        )
        for pref in preferred_names:
            for jar in jars:
                if pref in jar.name.lower():
                    return jar
        return jars[0]

    def stop(self, timeout_seconds: float = 120.0, force_kill_on_timeout: bool = False):
        proc = self.proc
        if proc is None:
            return True

        if proc.poll() is None:
            self.send_command("save-all")
            time.sleep(2)

        try:
            if (stdin := proc.stdin) is not None:
                stdin.write("\nstop\n")
                stdin.flush()
            deadline = time.monotonic() + max(10.0, float(timeout_seconds))
            is_win = platform.system() == "Windows"
            pause_sent = False
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                if is_win and not pause_sent:
                    recent = " ".join(self._recent_logs()).lower()
                    if "press any key to continue" in recent:
                        try:
                            if (stdin := proc.stdin) is not None:
                                stdin.write("\n")
                                stdin.flush()
                            pause_sent = True
                        except Exception:
                            pass
                try:
                    proc.wait(timeout=min(0.5, max(0.05, deadline - time.monotonic())))
                    break
                except subprocess.TimeoutExpired:
                    continue
        except Exception:
            pass

        if proc.poll() is None:
            if not force_kill_on_timeout:
                return False
            try:
                self._terminate_process_tree(proc, force=False)
                proc.wait(timeout=10)
            except Exception:
                pass
            if proc.poll() is None:
                try:
                    self._terminate_process_tree(proc, force=True)
                    proc.wait(timeout=5)
                except Exception:
                    return False
        if proc.poll() is None:
            return False
        self.proc = None
        with self.state_lock:
            self.ready = False
            self.started_at = None
            self.online_players.clear()
            self.player_stats.clear()
        return True

    def send_command(self, cmd):
        proc = self.proc
        if proc is not None and self.is_running():
            try:
                if (stdin := proc.stdin) is not None:
                    stdin.write(cmd + "\n")
                    stdin.flush()
                    return True
            except Exception:
                return False
        return False

    def is_ready(self):
        if not self.is_running():
            return False
        with self.state_lock:
            return self.ready

    def get_pid(self):
        if self.proc is None:
            return None
        return self.proc.pid

    def get_uptime_seconds(self):
        with self.state_lock:
            started_at = self.started_at
        if not self.is_running() or started_at is None:
            return 0
        return int(max(0, time.time() - started_at))

    def get_ram_mb(self):
        """Best-effort RSS lookup. Returns None when unavailable."""
        pid = self.get_pid()
        if pid is None:
            return None
        # Linux /proc path (fast, no dependency)
        try:
            with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        kb = int(line.split()[1])
                        return round(kb / 1024, 1)
        except Exception:
            pass
        # Windows / macOS fallback via psutil (already a soft dep for CPU metrics)
        try:
            import psutil
            proc = psutil.Process(pid)
            return round(proc.memory_info().rss / (1024 * 1024), 1)
        except Exception:
            return None

    def get_online_players(self):
        with self.state_lock:
            return sorted(self.online_players)

    def get_player_stats(self):
        info = {}
        with self.state_lock:
            players = sorted(self.online_players)
            stats_copy = {k: dict(v) for k, v in self.player_stats.items()}
        for p in players:
            entry = dict(stats_copy.get(p, {}))
            info[p] = {
                "gamemode": entry.get("gamemode", "unknown"),
                "health": entry.get("health"),
                "hunger": entry.get("hunger"),
                "updated_at": entry.get("updated_at"),
            }
        return info

    def _update_player_tracking(self, line: str):
        m_join = self.JOIN_PATTERN.search(line)
        if m_join:
            with self.state_lock:
                self.online_players.add(m_join.group(1))
            return

        m_leave = self.LEAVE_PATTERN.search(line)
        if m_leave:
            with self.state_lock:
                self.online_players.discard(m_leave.group(1))
                self.player_stats.pop(m_leave.group(1), None)
            return

        m_list = self.LIST_PATTERN.search(line)
        if m_list:
            count = int(m_list.group(1))
            names_blob = (m_list.group(2) or "").strip()
            if count == 0:
                with self.state_lock:
                    self.online_players.clear()
                    self.player_stats.clear()
                return
            if names_blob:
                names = [n.strip() for n in names_blob.split(",") if n.strip()]
                if names:
                    with self.state_lock:
                        self.online_players = set(names)
                        # prune stale entries
                        for k in list(self.player_stats.keys()):
                            if k not in self.online_players:
                                self.player_stats.pop(k, None)
            return

        m_nbt = self.NBT_PATTERN.search(line)
        if m_nbt:
            player = m_nbt.group(1)
            body = m_nbt.group(2)
            hm = re.search(r"Health:([0-9]+(?:\.[0-9]+)?)f", body)
            fm = re.search(r"foodLevel:(\d+)", body)
            gm = re.search(r"playerGameType:(\d+)", body)
            with self.state_lock:
                self.online_players.add(player)
                e = self.player_stats.setdefault(player, {})
                if hm:
                    try:
                        e["health"] = round(float(hm.group(1)), 1)
                    except Exception:
                        pass
                if fm:
                    try:
                        e["hunger"] = int(fm.group(1))
                    except Exception:
                        pass
                if gm:
                    gm_map = {"0": "survival", "1": "creative", "2": "adventure", "3": "spectator"}
                    e["gamemode"] = gm_map.get(gm.group(1), "unknown")
                e["updated_at"] = time.time()

    def get_logs(self, n=50):
        try:
            n_val = int(n)
        except (TypeError, ValueError):
            n_val = 50
        if n_val <= 0:
            return []
        with self.log_lock:
            return list(self.logs)[-n_val:]

    def clear_logs(self):
        with self.log_lock:
            self.logs.clear()

    def prepare_for_copy(self):
        """Recommended save-off flow for world backup"""
        if self.is_running():
            self.send_command("save-off")
            self.send_command("save-all")
            time.sleep(3)
            return True
        return False

    def resume_saves(self):
        if self.is_running():
            self.send_command("save-on")
