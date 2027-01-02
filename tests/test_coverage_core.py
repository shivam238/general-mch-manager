from __future__ import annotations

import builtins
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _set_isolated_env(tmp: Path) -> dict[str, str]:
    orig = os.environ.copy()
    os.environ["HOME"] = str(tmp / "home")
    os.environ["XDG_STATE_HOME"] = str(tmp / "xdg_state")
    os.environ["XDG_DATA_HOME"] = str(tmp / "xdg_data")
    os.environ["XDG_CONFIG_HOME"] = str(tmp / "xdg_config")
    os.environ["LOCALAPPDATA"] = str(tmp / "localappdata")
    os.environ["APPDATA"] = str(tmp / "appdata")
    os.environ["MC_BASE_STATE_DIR"] = str(tmp / "xdg_state" / "mc-host-manager")
    os.environ["MC_CLUSTER_STATE_DIR"] = str(tmp / "xdg_state" / "mc-host-manager" / "profiles" / "default")
    for k in ("MC_SERVER_PROFILE", "MC_AGENT_PINNED_PROFILE"):
        os.environ.pop(k, None)
    return orig


class ServerControllerCoreCoverageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pmw_cov_sc_"))
        self.orig_env = _set_isolated_env(self.tmp)
        self.srv = self.tmp / "server"
        self.srv.mkdir(parents=True)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.orig_env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_start_eula_false_missing_jar_and_popen_error(self):
        from utils.server_controller import ServerController

        sc = ServerController()
        (self.srv / "eula.txt").write_text("eula = false # not yet\n", encoding="utf-8")
        ok, msg = sc.start(self.srv, "server.jar", "-Xms512M")
        self.assertFalse(ok)
        self.assertIn("EULA is set to false", msg)

        (self.srv / "eula.txt").unlink()
        ok_no_eula, msg_no_eula = sc.start(self.srv, "missing.jar", "-Xms512M")
        self.assertFalse(ok_no_eula)
        self.assertIn("missing eula.txt", msg_no_eula)
        self.assertFalse((self.srv / "eula.txt").is_file())

        (self.srv / "eula.txt").write_text("eula=true\n", encoding="utf-8")
        ok_jar, msg_jar = sc.start(self.srv, "missing.jar", "-Xms512M")
        self.assertFalse(ok_jar)
        self.assertIn("Server jar not found", msg_jar)

        (self.srv / "paper-1.21.jar").write_bytes(b"jar")
        with mock.patch("utils.server_controller.subprocess.Popen", side_effect=OSError("spawn failed")):
            ok_pop, msg_pop = sc.start(self.srv, "missing.jar", '-Dfoo="a b"')
        self.assertFalse(ok_pop)
        self.assertIn("spawn failed", msg_pop)
        self.assertIsNone(sc.started_at)
        self.assertFalse(sc.ready)

    def test_real_subprocess_start_reader_log_sync_commands_and_graceful_stop(self):
        from utils.server_controller import ServerController

        shared_dir = self.tmp / "shared"
        shared_dir.mkdir(parents=True)
        py_script = self.srv / "fake_mc.py"
        py_script.write_text(
            "import sys, time\n"
            "print('[10:00:00] [Server thread/INFO]: Done (1.23s)! For help, type \"help\"', flush=True)\n"
            "print('[10:00:01] [Server thread/INFO]: Steve joined the game', flush=True)\n"
            "print('[10:00:02] [Server thread/INFO]: Steve has the following entity data: {Health:20.0f, foodLevel:18, playerGameType:0}', flush=True)\n"
            "for line in sys.stdin:\n"
            "    s = line.strip()\n"
            "    if not s:\n"
            "        continue\n"
            "    print('CMD:' + s, flush=True)\n"
            "    if s == 'stop':\n"
            "        break\n",
            encoding="utf-8",
        )
        if os.name == "nt":
            start_script = self.srv / "start.bat"
            start_script.write_text(f'@echo off\r\n"{sys.executable}" "{py_script}"\r\n', encoding="utf-8")
        else:
            start_script = self.srv / "start.sh"
            start_script.write_text(f"#!/usr/bin/env bash\nexec {sys.executable} {py_script}\n", encoding="utf-8")

        (self.srv / "eula.txt").write_text("eula=true\n", encoding="utf-8")
        sc = ServerController()
        ok, msg = sc.start(self.srv, "server.jar", "-Xms1G", shared_dir=str(shared_dir))
        self.assertTrue(ok, msg)
        self.assertFalse(sc.start(self.srv, "server.jar", "-Xms1G")[0])

        # Wait briefly for reader + log_sync_worker
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not sc.is_ready():
            time.sleep(0.05)
        self.assertTrue(sc.is_ready())
        self.assertIsNotNone(sc.get_pid())
        self.assertGreaterEqual(sc.get_uptime_seconds(), 0)

        stats = sc.get_player_stats()
        self.assertEqual(stats["Steve"]["health"], 20.0)
        self.assertEqual(stats["Steve"]["gamemode"], "survival")
        self.assertTrue(sc.send_command("say hello"))

        deadline2 = time.monotonic() + 4.0
        console_file = shared_dir / ".remote_console.json"
        while time.monotonic() < deadline2 and not console_file.is_file():
            time.sleep(0.05)
        self.assertTrue(console_file.is_file())
        parsed_console = json.loads(console_file.read_text(encoding="utf-8"))
        self.assertTrue(any("Done (1.23s)!" in ln for ln in parsed_console["logs"]))

        with mock.patch("utils.server_controller.time.sleep", lambda _s: None):
            self.assertTrue(sc.stop(timeout_seconds=10.0))
        self.assertFalse(sc.is_running())
        self.assertFalse(sc.is_ready())
        self.assertFalse(sc.send_command("noop"))
        self.assertTrue(sc.stop())
        sc.clear_logs()
        self.assertEqual(sc.get_logs(), [])

    def test_fatal_pattern_immediate_exit_and_force_kill_timeout(self):
        from utils.server_controller import ServerController

        # 1. Fatal startup log line triggers terminate + clean failure state
        if os.name == "nt":
            (self.srv / "start.bat").write_text(
                "@echo off\r\necho Error: Unable to access jarfile bad.jar\r\nping -n 10 127.0.0.1 >nul\r\n",
                encoding="utf-8",
            )
        else:
            (self.srv / "start.sh").write_text(
                "#!/usr/bin/env bash\n"
                "echo 'Error: Unable to access jarfile bad.jar'\n"
                "sleep 10\n",
                encoding="utf-8",
            )
        (self.srv / "eula.txt").write_text("eula=true\n", encoding="utf-8")
        sc = ServerController()
        ok, msg = sc.start(self.srv, "bad.jar", "-Xms1G")
        self.assertFalse(ok)
        self.assertIn("Server startup failed", msg)
        self.assertFalse(sc.is_running())
        self.assertIsNone(sc.proc)

        # 2. Immediate non-fatal exit reports exit code
        if os.name == "nt":
            (self.srv / "start.bat").write_text("@echo off\r\necho boom line\r\nexit /b 7\r\n", encoding="utf-8")
        else:
            (self.srv / "start.sh").write_text("#!/usr/bin/env bash\necho 'boom line'\nexit 7\n", encoding="utf-8")
        ok2, msg2 = sc.start(self.srv, "bad.jar", "-Xms1G")
        self.assertFalse(ok2)
        self.assertIn("code 7", msg2)

        # 3. Process ignoring stdin stop gets terminated via force_kill_on_timeout=True
        if os.name == "nt":
            (self.srv / "start.bat").write_text(
                f'@echo off\r\n"{sys.executable}" -c "import time; time.sleep(30)"\r\n',
                encoding="utf-8",
            )
        else:
            (self.srv / "start.sh").write_text(
                f"#!/usr/bin/env bash\nexec {sys.executable} -c \"import time; time.sleep(30)\"\n",
                encoding="utf-8",
            )
        sc3 = ServerController()
        ok3, msg3 = sc3.start(self.srv, "server.jar", "-Xms1G")
        self.assertTrue(ok3, msg3)
        try:
            with mock.patch("utils.server_controller.time.sleep", lambda _s: None):
                stopped = sc3.stop(timeout_seconds=0.05, force_kill_on_timeout=False)
                self.assertFalse(stopped)
                stopped_force = sc3.stop(timeout_seconds=0.05, force_kill_on_timeout=True)
                self.assertTrue(stopped_force)
        finally:
            if sc3.is_running() and sc3.proc is not None:
                sc3.proc.kill()
                sc3.proc.wait(timeout=3)

    def test_java_discovery_version_parsing_jar_priority_and_env(self):
        from utils.server_controller import ServerController

        # Version parsing across Java 8, 17, 21, invalid
        with mock.patch("utils.server_controller.subprocess.run") as m_run:
            m_run.return_value = mock.MagicMock(stderr='openjdk version "1.8.0_392"', stdout="")
            self.assertEqual(ServerController._java_major_version("java"), 8)
            m_run.return_value = mock.MagicMock(stderr="openjdk 21.0.3 2024-04-16", stdout="")
            self.assertEqual(ServerController._java_major_version("java"), 21)
            m_run.return_value = mock.MagicMock(stderr="garbled", stdout="")
            self.assertEqual(ServerController._java_major_version("java"), 0)
            m_run.side_effect = OSError("missing")
            self.assertEqual(ServerController._java_major_version("bad"), 0)

        # Resolve jar preference over unrelated jar
        jar_a = self.srv / "helper.jar"
        jar_b = self.srv / "paper-1.21.4.jar"
        jar_a.write_bytes(b"a")
        jar_b.write_bytes(b"b")
        self.assertEqual(ServerController._resolve_server_jar(self.srv, "absent.jar"), jar_b)

        # Discover JDK >= 21 inside fake JAVA_HOME / PATH fallback
        fake_jdk = self.tmp / "jdk21"
        (fake_jdk / "bin").mkdir(parents=True)
        exe_name = "java.exe" if os.name == "nt" else "java"
        fake_java = fake_jdk / "bin" / exe_name
        fake_java.write_text("#!/bin/sh\necho 'openjdk version \"21.0.1\"' >&2\n", encoding="utf-8")
        fake_java.chmod(0o755)
        with mock.patch.dict(os.environ, {"JAVA_HOME": str(fake_jdk), "PATH": ""}), \
             mock.patch("utils.server_controller.shutil.which", return_value=None), \
             mock.patch.object(ServerController, "_java_major_version", return_value=21):
            resolved = ServerController._resolve_java_binary("")
            self.assertEqual(resolved, str(fake_java))
            env = ServerController()._build_process_env(str(fake_java))
            self.assertTrue(env["PATH"].startswith(str(fake_jdk / "bin")))
            self.assertEqual(env["JAVA_HOME"], str(fake_jdk))

        # Windows terminate_process_tree force path
        sc_win = ServerController()
        fake_p = mock.MagicMock()
        fake_p.pid = 4242
        fake_p.poll.side_effect = [None, None, 0]
        with mock.patch("platform.system", return_value="Windows"), \
             mock.patch("utils.server_controller.subprocess.run") as m_taskkill:
            sc_win._terminate_process_tree(fake_p, force=True)
        m_taskkill.assert_called_once()
        fake_p.kill.assert_called_once()


class McAgentRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pmw_cov_ag_"))
        self.orig_env = _set_isolated_env(self.tmp)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.orig_env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_run_agent_real_ephemeral_server_and_agent_shutdown(self):
        import urllib.request
        import mc_agent
        from utils.cluster_state import LOCAL_TOKEN_HEADER, get_or_create_local_token, load_cluster_config, save_cluster_config

        srv_dir = self.tmp / "srv"
        srv_dir.mkdir(parents=True)
        cfg = load_cluster_config()
        cfg["server_dir"] = str(srv_dir)
        cfg["backups_dir"] = str(self.tmp / "backups")
        save_cluster_config(cfg)
        token = get_or_create_local_token()

        # Reserve an ephemeral port by wrapping AgentHTTPServer temporarily
        orig_cls = mc_agent.AgentHTTPServer
        bound_port_holder = []

        class EphemeralAgentHTTPServer(orig_cls):
            def __init__(self, server_address, RequestHandlerClass):
                super().__init__((server_address[0], 0), RequestHandlerClass)
                bound_port_holder.append(self.server_address[1])

        orig_env_sync = os.environ.get("MC_AUTO_SYNC_INTERVAL")
        os.environ["MC_AUTO_SYNC_INTERVAL"] = "0.2"
        step_calls = []

        class FakeWatcher:
            def __init__(self, _sc):
                pass

            def step(self):
                step_calls.append(1)
                if len(step_calls) == 1:
                    raise RuntimeError("transient step error")

        try:
            with mock.patch.object(mc_agent, "AgentHTTPServer", EphemeralAgentHTTPServer), \
                 mock.patch.object(mc_agent, "OfflineAutoSyncWatcher", FakeWatcher), \
                 mock.patch.object(mc_agent.signal, "signal"), \
                 mock.patch.object(mc_agent.win_providers, "stop_all") as m_stop_all:
                t = threading.Thread(
                    target=mc_agent.run_agent,
                    kwargs={"bind_host": "127.0.0.1", "port": 7999},
                    daemon=True,
                )
                t.start()
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and not bound_port_holder:
                    time.sleep(0.02)
                self.assertTrue(bound_port_holder)
                port = bound_port_holder[0]

                time.sleep(0.35)
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/v1/local/agent-shutdown",
                    data=b"",
                    method="POST",
                    headers={LOCAL_TOKEN_HEADER: token, "Host": f"127.0.0.1:{port}"},
                )
                with urllib.request.urlopen(req, timeout=5.0) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(resp.status, 200)
                    self.assertTrue(body["ok"])
                t.join(timeout=5.0)
                self.assertFalse(t.is_alive())
                self.assertGreaterEqual(len(step_calls), 1)
                m_stop_all.assert_called()
        finally:
            if orig_env_sync is None:
                os.environ.pop("MC_AUTO_SYNC_INTERVAL", None)
            else:
                os.environ["MC_AUTO_SYNC_INTERVAL"] = orig_env_sync


class ProcessGuardCoverageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pmw_cov_pg_"))
        self.orig_env = _set_isolated_env(self.tmp)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.orig_env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_bind_ip_udp_ports_pid_alive_tmux_and_wait_stopped(self):
        from utils import process_guard

        srv = self.tmp / "srv"
        srv.mkdir(parents=True)
        (srv / "server.properties").write_text("server-ip=100.64.1.9\nserver-port=25565\n", encoding="utf-8")
        self.assertEqual(process_guard._tcp_probe_hosts(srv), ["100.64.1.9", "127.0.0.1"])

        # UDP ss output edge cases: :2445 must NOT match 24454, :24454 MUST match
        with mock.patch("platform.system", return_value="Linux"), \
             mock.patch("utils.process_guard.subprocess.run", return_value=mock.MagicMock(stdout="UNCONN 0 0 0.0.0.0:2445 0.0.0.0:*\n")):
            self.assertFalse(process_guard.is_port_listening_udp(24454))
        with mock.patch("platform.system", return_value="Linux"), \
             mock.patch("utils.process_guard.subprocess.run", return_value=mock.MagicMock(stdout="UNCONN 0 0 *:24454 *:*\n")):
            self.assertTrue(process_guard.is_port_listening_udp(24454))

        # Windows UDP & pid_alive fallbacks when psutil absent
        real_import = builtins.__import__

        def block_psutil(name, *args, **kwargs):
            if name == "psutil":
                raise ImportError("no psutil")
            return real_import(name, *args, **kwargs)

        with mock.patch("platform.system", return_value="Windows"), \
             mock.patch("builtins.__import__", side_effect=block_psutil):
            with mock.patch("utils.process_guard.subprocess.run", return_value=mock.MagicMock(stdout="  UDP    0.0.0.0:24454   *:*   111\n")):
                self.assertTrue(process_guard.is_port_listening_udp(24454))
            with mock.patch("utils.process_guard.subprocess.run", return_value=mock.MagicMock(stdout='"java.exe","9876","Console","1","10,000 K"\n')):
                self.assertTrue(process_guard.pid_alive(9876))
            with mock.patch("utils.process_guard.subprocess.run", return_value=mock.MagicMock(stdout="INFO: No tasks running\n")):
                self.assertFalse(process_guard.pid_alive(9876))

        # Linux pid_alive zombie + permission + nonexistent
        self.assertFalse(process_guard.pid_alive(0))
        self.assertFalse(process_guard.pid_alive(-1))
        self.assertTrue(process_guard.pid_alive(os.getpid()))
        with mock.patch("platform.system", return_value="Linux"), \
             mock.patch("os.kill", side_effect=PermissionError("eperm")):
            self.assertTrue(process_guard.pid_alive(999))
        with mock.patch("platform.system", return_value="Linux"), \
             mock.patch("os.kill", return_value=None), \
             mock.patch.object(Path, "read_text", return_value="123 (java) Z 1 1 1"):
            self.assertFalse(process_guard.pid_alive(123))

        # tmux & runner pid
        with mock.patch("platform.system", return_value="Linux"), \
             mock.patch("utils.process_guard.subprocess.run", return_value=mock.MagicMock(returncode=0)):
            self.assertTrue(process_guard.tmux_session_exists("mc-test"))
        with mock.patch("platform.system", return_value="Windows"):
            self.assertFalse(process_guard.tmux_session_exists("mc-test"))

        (srv / ".mc-runner.pid").write_text("invalid", encoding="utf-8")
        self.assertIsNone(process_guard.read_runner_pid(srv))
        (srv / ".mc-runner.pid").write_text("54321", encoding="utf-8")
        self.assertEqual(process_guard.read_runner_pid(srv), 54321)

        with mock.patch("utils.process_guard.inspect_minecraft_runtime", side_effect=[{"running": True}, {"running": False}]), \
             mock.patch("utils.process_guard.time.sleep", lambda _s: None):
            ok_stopped, st = process_guard.wait_for_minecraft_stopped(srv, timeout_seconds=1.0, poll_interval=0.01)
            self.assertTrue(ok_stopped)
            self.assertFalse(st["running"])

    def test_find_minecraft_java_pids_windows_and_proc_scan(self):
        from utils import process_guard
        from utils.cluster_state import save_cluster_config

        srv_a = (self.tmp / "srv_a").resolve()
        srv_b = (self.tmp / "srv_b").resolve()
        srv_a.mkdir(parents=True)
        srv_b.mkdir(parents=True)

        cfg = {"server_dir": str(srv_b), "cluster_id": "b", "node_id": "n1", "node_name": "N1", "os": "linux"}
        save_cluster_config(cfg)

        real_import = builtins.__import__

        def block_psutil(name, *args, **kwargs):
            if name == "psutil":
                raise ImportError("no psutil")
            return real_import(name, *args, **kwargs)

        # Windows CIM JSON parsing (single dict & list) while excluding srv_b
        with mock.patch("platform.system", return_value="Windows"), \
             mock.patch("builtins.__import__", side_effect=block_psutil), \
             mock.patch("utils.process_guard.subprocess.run") as m_run:
            m_run.side_effect = [
                mock.MagicMock(stdout='"java.exe","101"'),
                mock.MagicMock(stdout=""),
                mock.MagicMock(stdout=json.dumps([
                    {"ProcessId": 101, "CommandLine": f'java -jar "{srv_a}\\paper.jar"'},
                    {"ProcessId": 102, "CommandLine": f'java -jar "{srv_b}\\paper.jar"'},
                ])),
            ]
            pids = process_guard.find_minecraft_java_pids(srv_a, server_jar="paper.jar")
            self.assertEqual(pids, [101])


class ProvidersCoverageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pmw_cov_prv_"))
        self.orig_env = _set_isolated_env(self.tmp)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.orig_env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_playit_and_ssh_relay_lifecycle_and_injection_guard(self):
        import struct
        from utils.providers_win import (
            WindowsProviderManager,
            _dns_read_name,
            resolve_playit_join_endpoints,
            update_duckdns_record,
        )

        pm = WindowsProviderManager()
        # Reject SSH option injection in host/user
        key = self.tmp / "id_ed25519"
        key.write_text("dummy", encoding="utf-8")
        ok_bad, msg_bad = pm.start_relay({"mc_port": 25565, "providers": {"relay_ssh": {"host": "-oProxyCommand=calc", "key_path": str(key)}}})
        self.assertFalse(ok_bad)
        self.assertIn("Invalid relay_ssh host", msg_bad)

        ok_bad_u, _ = pm.start_relay({"mc_port": 25565, "providers": {"relay_ssh": {"host": "1.2.3.4", "user": "-baduser", "key_path": str(key)}}})
        self.assertFalse(ok_bad_u)

        # Fake relay process starts cleanly, drains stderr, stops cleanly
        fake_ssh_proc = mock.MagicMock()
        fake_ssh_proc.poll.return_value = None
        fake_ssh_proc.stderr = mock.MagicMock()
        fake_ssh_proc.stderr.readline.return_value = b""
        with mock.patch("utils.providers_win.shutil.which", return_value="/usr/bin/ssh"), \
             mock.patch("utils.providers_win.subprocess.Popen", return_value=fake_ssh_proc) as m_popen, \
             mock.patch("utils.providers_win.time.sleep", lambda _s: None):
            ok_rel, addr_rel = pm.start_relay({"mc_port": 25565, "providers": {"relay_ssh": {"host": "relay.example", "user": "mc", "remote_port": 25566, "key_path": str(key)}}})
            self.assertTrue(ok_rel)
            self.assertEqual(addr_rel, "relay.example:25566")
            cmd_passed = m_popen.call_args[0][0]
            self.assertIn("--", cmd_passed)
            self.assertEqual(cmd_passed[-1], "mc@relay.example")
        pm.stop_relay()
        fake_ssh_proc.terminate.assert_called_once()

        # Fake Playit process parses output URL, then stops cleanly
        fake_playit = mock.MagicMock()
        fake_playit.poll.return_value = None
        fake_playit.stdout = iter(["tunnel ready at test-smp.joinmc.link:25565\n"])
        fake_exe = self.tmp / "playit.exe"
        fake_exe.write_text("exe", encoding="utf-8")
        with mock.patch("utils.providers_win.has_systemd_playit", return_value=False), \
             mock.patch("utils.providers_win.find_playit_exe", return_value=str(fake_exe)), \
             mock.patch("utils.providers_win.subprocess.Popen", return_value=fake_playit), \
             mock.patch("utils.providers_win.resolve_playit_join_endpoints", return_value={"playit": "test-smp.joinmc.link:25565", "playit_ip": ""}), \
             mock.patch("utils.providers_win.time.sleep", lambda _s: None):
            res = pm.apply_providers({"mc_port": 25565, "providers": {}}, ["playit"])
            self.assertTrue(res["results"]["playit"]["ok"])
            self.assertIn("playit", res["active_providers"])
        ok_sp, _ = pm.stop_playit(keep_if_shared=False)
        self.assertTrue(ok_sp)

        # DNS SRV parsing & loop-pointer protection + resolve_playit_join_endpoints
        loop_pkt = b"\x00" * 12 + b"\xc0\x0c"
        self.assertEqual(_dns_read_name(loop_pkt, 12)[0], "")

        class _FakeUDPSock:
            def __init__(self, *a, **kw):
                self._pkt = b""

            def settimeout(self, _t):
                pass

            def sendto(self, pkt, _dst):
                self._pkt = pkt

            def recvfrom(self, _n):
                txid = self._pkt[:2]
                qsection = self._pkt[12:]
                target = b"\x04edge\x07example\x03net\x00"
                rdata = struct.pack("!HHH", 0, 5, 25577) + target
                ans = b"\xc0\x0c" + struct.pack("!HHIH", 33, 1, 60, len(rdata)) + rdata
                hdr = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
                return hdr + qsection + ans, ("1.1.1.1", 53)

            def close(self):
                pass

        with mock.patch("utils.providers_win.socket.socket", _FakeUDPSock), \
             mock.patch("utils.providers_win._resolve_ipv4_fast", return_value="203.0.113.9"):
            ep_out = resolve_playit_join_endpoints("srv-test.example.com", ttl_s=0.0)
        self.assertEqual(ep_out["playit"], "srv-test.example.com:25577")
        self.assertEqual(ep_out["playit_ip"], "203.0.113.9:25577")

        # DuckDNS missing config + secret redaction on network exception
        ok_dk, _ = update_duckdns_record("", "", "")
        self.assertFalse(ok_dk)
        with mock.patch("requests.get", side_effect=RuntimeError("https://www.duckdns.org/update?token=supersecret")):
            ok_err, msg_err = update_duckdns_record("mysmp.duckdns.org", "supersecret", "100.64.0.1")
        self.assertFalse(ok_err)
        self.assertNotIn("supersecret", msg_err)


if __name__ == "__main__":
    unittest.main()
