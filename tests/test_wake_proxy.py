"""Tests for the loopback-only Minecraft Wake-on-Join proxy."""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import mc_cli
from utils.cluster_state import load_cluster_config, save_cluster_config
from utils.process_guard import is_port_listening_tcp
from utils.wake_proxy import (
    IdleAutoStopWatcher,
    UdpVoiceForwarder,
    WakeProxyManager,
    _build_starting_motd,
    _is_self_loop_target,
    _parse_host_port,
    _read_mc_packet,
    _remove_wake_stamp,
    _write_wake_stamp,
    build_mc_packet,
    clamp_idle_minutes,
    clamp_wake_cooldown,
    encode_mc_string,
    encode_varint,
    normalize_wake_mode,
    normalize_wake_providers,
    parse_handshake_packet,
    query_mc_players_online,
    read_varint_from_bytes,
    send_desktop_notification,
    wake_proxy_is_holding_port,
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _handshake_bytes(host: str, port: int, next_state: int, proto: int = 767) -> bytes:
    payload = (
        encode_varint(proto)
        + encode_mc_string(host)
        + struct.pack(">H", port)
        + encode_varint(next_state)
    )
    return build_mc_packet(0x00, payload)


def _mc_status_ping(port: int, proto: int = 767) -> tuple[dict, bytes]:
    with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
        s.sendall(_handshake_bytes("localhost", port, 1, proto=proto))
        s.sendall(build_mc_packet(0x00, b""))
        resp_body = _read_mc_packet(s, max_len=4096)
        pkt_id, off = read_varint_from_bytes(resp_body, 0)
        assert pkt_id == 0x00
        str_len, off = read_varint_from_bytes(resp_body, off)
        data = json.loads(resp_body[off : off + str_len].decode("utf-8"))
        ping_payload = struct.pack(">q", 123456789)
        s.sendall(build_mc_packet(0x01, ping_payload))
        pong_body = _read_mc_packet(s, max_len=64)
        pong_id, pong_off = read_varint_from_bytes(pong_body, 0)
        assert pong_id == 0x01
        return data, pong_body[pong_off:]


def _mc_login_attempt(port: int, player: str = "Steve", proto: int = 767) -> str:
    with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
        s.sendall(_handshake_bytes("localhost", port, 2, proto=proto))
        s.sendall(build_mc_packet(0x00, encode_mc_string(player)))
        resp_body = _read_mc_packet(s, max_len=4096)
        pkt_id, off = read_varint_from_bytes(resp_body, 0)
        assert pkt_id == 0x00
        str_len, off = read_varint_from_bytes(resp_body, off)
        doc = json.loads(resp_body[off : off + str_len].decode("utf-8"))
        return str(doc.get("text") or "")


class _FakeMcServer:
    def __init__(self, running: bool = False) -> None:
        self._running = running

    def is_running(self) -> bool:
        return self._running


class WakeProxyProtocolTests(unittest.TestCase):
    def test_handshake_roundtrip_and_helpers(self):
        raw = _handshake_bytes("localhost", 25565, 2, proto=767)
        pkt_len, off = read_varint_from_bytes(raw, 0)
        self.assertEqual(pkt_len, len(raw) - off)
        hs = parse_handshake_packet(raw[off:])
        self.assertEqual(hs["protocol_version"], 767)
        self.assertEqual(hs["host"], "localhost")
        self.assertEqual(hs["port"], 25565)
        self.assertEqual(hs["next_state"], 2)
        self.assertEqual(normalize_wake_mode("crossplay"), "crossplay")
        self.assertEqual(normalize_wake_mode("bogus"), "local")
        self.assertEqual(clamp_wake_cooldown(1), 15)
        self.assertEqual(clamp_wake_cooldown(9999), 600)
        self.assertEqual(clamp_wake_cooldown("bad"), 90)


class WakeProxyManagerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pmw_wake_"))
        self.port = _free_port()
        self.cfg = {
            "enabled": False,
            "node_id": "alex-linux",
            "mc_port": self.port,
            "server_dir": str(self.tmp),
            "wake_on_join": True,
            "wake_mode": "local",
            "wake_cooldown_seconds": 60,
        }
        self.triggers: list[tuple[dict, str]] = []
        self.other_host = (False, "", "")
        self.fake_mc = _FakeMcServer(running=False)
        self.mgr = WakeProxyManager(
            self.fake_mc,
            cfg_loader=lambda: dict(self.cfg),
            start_launcher=self._record_trigger,
            other_host_checker=lambda _c: self.other_host,
            runtime_inspector=lambda _c: {"running": False},
            state_dir=self.tmp,
        )

    def tearDown(self):
        self.mgr.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _record_trigger(self, cfg: dict, mode: str) -> tuple[bool, str]:
        self.triggers.append((cfg, mode))
        return True, "ok"

    def test_status_ping_does_not_start_and_echoes_pong(self):
        st = self.mgr.sync()
        self.assertTrue(st["listening"])
        doc, pong = _mc_status_ping(self.port, proto=766)
        self.assertEqual(doc["version"]["protocol"], 766)
        self.assertIn("auto-start", doc["description"]["text"].lower())
        self.assertEqual(pong, struct.pack(">q", 123456789))
        self.assertEqual(self.triggers, [])

    def test_status_ping_shows_active_other_host(self):
        self.cfg["wake_auto_connect"] = False
        self.other_host = (True, "Alice", "100.2.3.4:25565")
        self.mgr.sync()
        doc, _ = _mc_status_ping(self.port)
        self.assertIn("Alice", doc["description"]["text"])
        self.assertIn("100.2.3.4:25565", doc["description"]["text"])
        self.assertEqual(self.triggers, [])

    def test_login_triggers_start_and_releases_port(self):
        self.mgr.sync()
        self.assertTrue(self.mgr.is_listening())
        # Empty EOF probe (like is_port_listening_tcp) must NOT trigger start.
        with socket.create_connection(("127.0.0.1", self.port), timeout=2.0):
            pass
        time.sleep(0.05)
        self.assertEqual(self.triggers, [])
        self.assertTrue(self.mgr.is_listening())

        msg = _mc_login_attempt(self.port, player="Shivam")
        self.assertIn("Starting server", msg)
        deadline = time.monotonic() + 2.0
        while not self.triggers and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(len(self.triggers), 1)
        self.assertEqual(self.triggers[0][1], "local")
        # Port must be released immediately so real Minecraft can bind it.
        self.assertFalse(self.mgr.is_listening())
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind(("127.0.0.1", self.port))

    def test_login_refused_when_other_host_active(self):
        self.cfg["wake_auto_connect"] = False
        self.other_host = (True, "Bob", "bob.duckdns.org:25565")
        self.mgr.sync()
        msg = _mc_login_attempt(self.port)
        self.assertIn("Bob", msg)
        self.assertIn("bob.duckdns.org:25565", msg)
        self.assertEqual(self.triggers, [])
        self.assertTrue(self.mgr.is_listening())

    def test_login_refused_when_can_host_disabled(self):
        self.cfg.update({
            "enabled": True,
            "cluster_owner": "owner1",
            "node_id": "sam",
            "member_permissions": {"sam": {"can_host": False}},
        })
        self.mgr.sync()
        msg = _mc_login_attempt(self.port)
        self.assertIn("can_host", msg)
        self.assertEqual(self.triggers, [])

    def test_cooldown_prevents_duplicate_triggers(self):
        self.mgr.sync()
        _mc_login_attempt(self.port)
        deadline = time.monotonic() + 2.0
        while not self.triggers and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(len(self.triggers), 1)
        # sync() must keep port free while cooldown is active.
        st = self.mgr.sync()
        self.assertFalse(st["listening"])
        self.assertGreater(st["cooldown_remaining"], 0)

    def test_port_probe_ignores_wake_proxy_only(self):
        self.mgr.sync()
        self.assertTrue(wake_proxy_is_holding_port(self.port, state_dir=self.tmp))
        self.assertFalse(is_port_listening_tcp(self.port))
        self.mgr.suspend()
        self.assertFalse(wake_proxy_is_holding_port(self.port, state_dir=self.tmp))
        # A real non-wake listener must still be detected as True.
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", self.port))
        srv.listen(1)
        try:
            self.assertTrue(is_port_listening_tcp(self.port))
        finally:
            srv.close()
        self.mgr.resume()
        self.assertTrue(self.mgr.is_listening())

    def test_stamp_file_cross_process_detection_and_stale_cleanup(self):
        p = _free_port()
        _write_wake_stamp(p, state_dir=self.tmp)
        self.assertTrue(wake_proxy_is_holding_port(p, state_dir=self.tmp))
        _remove_wake_stamp(state_dir=self.tmp, only_own_pid=True)
        self.assertFalse(wake_proxy_is_holding_port(p, state_dir=self.tmp))
        # Dead PID stamp is cleaned up automatically.
        stamp = self.tmp / ".mc-wake-proxy.json"
        stamp.write_text(json.dumps({"pid": 99999999, "port": p, "host": "127.0.0.1"}), encoding="utf-8")
        with mock.patch("utils.process_guard.pid_alive", return_value=False):
            self.assertFalse(wake_proxy_is_holding_port(p, state_dir=self.tmp))
        self.assertFalse(stamp.exists())

    def test_malformed_packet_does_not_crash_listener(self):
        self.mgr.sync()
        with socket.create_connection(("127.0.0.1", self.port), timeout=2.0) as s:
            s.sendall(b"\xff\xff\xff\xff\xff\xff")
        time.sleep(0.05)
        self.assertEqual(self.triggers, [])
        doc, _ = _mc_status_ping(self.port)
        self.assertIn("PassMyWorld", doc["description"]["text"])

    def test_crash_or_ingame_stop_rearms_wake_proxy(self):
        self.mgr.sync()
        self.assertTrue(self.mgr.is_listening())
        # Simulate /v1/local/start suspending the listener before launching Minecraft.
        self.mgr.suspend()
        self.assertFalse(self.mgr.is_listening())
        # Server starts running and agent observes it.
        self.fake_mc._running = True
        self.assertFalse(self.mgr.sync()["listening"])
        # Server crashes or stops via in-game /stop (no /v1/local/stop resume call).
        self.fake_mc._running = False
        st = self.mgr.sync()
        self.assertFalse(st["suspended"])
        self.assertTrue(st["listening"])


class WakeCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pmw_wake_cli_"))
        self.orig_env = dict(os.environ)
        os.environ["MC_CLUSTER_STATE_DIR"] = str(self.tmp)
        os.environ["MC_BASE_STATE_DIR"] = str(self.tmp / "base")
        os.environ["MCSERVER_PLAIN_UI"] = "1"
        cfg = load_cluster_config()
        cfg["server_dir"] = str(self.tmp / "srv")
        (self.tmp / "srv").mkdir(parents=True, exist_ok=True)
        save_cluster_config(cfg)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.orig_env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_wake_cli_on_status_off(self):
        with mock.patch.object(mc_cli, "_agent_alive", return_value=False):
            self.assertEqual(mc_cli.main(["wake", "on", "--mode", "crossplay", "--cooldown", "120"]), 0)
            cfg = load_cluster_config()
            self.assertTrue(cfg["wake_on_join"])
            self.assertEqual(cfg["wake_mode"], "crossplay")
            self.assertEqual(cfg["wake_cooldown_seconds"], 120)
            self.assertEqual(mc_cli.main(["wake", "status"]), 0)
            self.assertEqual(mc_cli.main(["wake", "off"]), 0)
            cfg2 = load_cluster_config()
            self.assertFalse(cfg2["wake_on_join"])

    def test_local_wake_endpoints_require_auth(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from utils.cluster_api import handle_cluster_get, handle_cluster_post
        from utils.cluster_state import get_or_create_local_token
        import requests

        tok = get_or_create_local_token()
        mgr = WakeProxyManager(_FakeMcServer(False), runtime_inspector=lambda _c: {"running": False}, state_dir=self.tmp)

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                return

            def do_GET(self):
                if not handle_cluster_get(self, self.path, _FakeMcServer(False), wake_proxy=mgr):
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self):
                if not handle_cluster_post(self, self.path, _FakeMcServer(False), wake_proxy=mgr):
                    self.send_response(404)
                    self.end_headers()

        srv = HTTPServer(("127.0.0.1", 0), H)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            base = f"http://127.0.0.1:{port}"
            self.assertEqual(requests.get(base + "/v1/local/wake/status", timeout=3).status_code, 401)
            r = requests.get(base + "/v1/local/wake/status", headers={"X-MC-Local-Token": tok}, timeout=3)
            self.assertEqual(r.status_code, 200)
            self.assertFalse(r.json()["enabled"])
            self.assertEqual(r.json()["providers"], ["playit", "tailscale"])
            r2 = requests.post(base + "/v1/local/wake/suspend", headers={"X-MC-Local-Token": tok}, json={}, timeout=3)
            self.assertEqual(r2.status_code, 200)
            self.assertTrue(r2.json()["wake_proxy"]["suspended"])
            self.assertEqual(requests.get(base + "/v1/local/idle/status", timeout=3).status_code, 401)
            r3 = requests.get(base + "/v1/local/idle/status", headers={"X-MC-Local-Token": tok}, timeout=3)
            self.assertEqual(r3.status_code, 200)
            self.assertTrue(r3.json()["enabled"])
            self.assertEqual(r3.json()["minutes"], 5)
        finally:
            mgr.stop()
            srv.shutdown()
            srv.server_close()


class IdleAutoStopTests(unittest.TestCase):
    def test_clamp_idle_minutes(self):
        self.assertEqual(clamp_idle_minutes(0), 1)
        self.assertEqual(clamp_idle_minutes(-5), 1)
        self.assertEqual(clamp_idle_minutes(9999), 1440)
        self.assertEqual(clamp_idle_minutes("bad"), 5)
        self.assertEqual(clamp_idle_minutes(5), 5)

    def test_query_mc_players_online_real_socket(self):
        port = _free_port()
        online_box = [2]
        stop = threading.Event()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", port))
        srv.listen(4)
        srv.settimeout(0.2)

        def _serve():
            while not stop.is_set():
                try:
                    c, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with c:
                    try:
                        _read_mc_packet(c)
                        _read_mc_packet(c)
                        doc = {"version": {"name": "1.21", "protocol": 767}, "players": {"online": online_box[0], "max": 20}, "description": {"text": "test"}}
                        c.sendall(build_mc_packet(0x00, encode_mc_string(json.dumps(doc))))
                    except Exception:
                        pass

        t = threading.Thread(target=_serve, daemon=True)
        t.start()
        try:
            self.assertEqual(query_mc_players_online(port, timeout=1.5), 2)
            online_box[0] = 0
            self.assertEqual(query_mc_players_online(port, timeout=1.5), 0)
        finally:
            stop.set()
            srv.close()
        self.assertIsNone(query_mc_players_online(_free_port(), timeout=0.3))

    def test_idle_watcher_lifecycle_reset_and_last_second_abort(self):
        class _Mc:
            def __init__(self):
                self.running = True
                self.ready = True
                self.uptime = 120.0

            def is_running(self):
                return self.running

            def is_ready(self):
                return self.ready

            def get_uptime_seconds(self):
                return self.uptime

        mc = _Mc()
        now = [1000.0]
        counts: list[int | None] = []
        stopped: list[dict] = []
        cfg = {"idle_shutdown_enabled": True, "idle_shutdown_minutes": 5, "mc_port": 25565}

        w = IdleAutoStopWatcher(
            mc,
            cfg_loader=lambda: dict(cfg),
            player_counter=lambda _c: counts.pop(0),
            stop_launcher=lambda c: (stopped.append(c), (True, "ok"))[1],
            grace_seconds=60.0,
            clock=lambda: now[0],
        )

        # Startup grace period skips counting.
        mc.ready = False
        mc.uptime = 10.0
        self.assertEqual(w.step(), "grace")
        mc.ready = True

        # Occupied resets timer.
        counts[:] = [1]
        self.assertEqual(w.step(), "occupied")

        # Empty starts counting at t=1000.
        counts[:] = [0]
        self.assertEqual(w.step(), "counting")
        now[0] = 1200.0
        counts[:] = [0]
        self.assertEqual(w.step(), "counting")
        self.assertEqual(w.status()["empty_seconds"], 200)

        # Unknown ping (None) resets timer safely.
        counts[:] = [None]
        self.assertEqual(w.step(), "unknown")
        self.assertEqual(w.status()["empty_seconds"], 0)

        # Empty for full 300s, but confirm re-check sees 1 player -> aborts!
        now[0] = 2000.0
        counts[:] = [0]
        self.assertEqual(w.step(), "counting")
        now[0] = 2305.0
        counts[:] = [0, 1]
        self.assertEqual(w.step(), "aborted_active")
        self.assertEqual(len(stopped), 0)

        # Empty for full 300s and confirm sees 0 -> triggers stop once!
        now[0] = 3000.0
        counts[:] = [0]
        self.assertEqual(w.step(), "counting")
        now[0] = 3301.0
        counts[:] = [0, 0]
        self.assertEqual(w.step(), "triggered")
        self.assertEqual(len(stopped), 1)

        # Disabled config never stops.
        cfg["idle_shutdown_enabled"] = False
        self.assertEqual(w.step(), "disabled")

    def test_idle_cli_defaults_set_and_off(self):
        tmp = Path(tempfile.mkdtemp(prefix="pmw_idle_cli_"))
        orig = dict(os.environ)
        try:
            os.environ["MC_CLUSTER_STATE_DIR"] = str(tmp)
            os.environ["MC_BASE_STATE_DIR"] = str(tmp / "base")
            os.environ["MCSERVER_PLAIN_UI"] = "1"
            cfg = load_cluster_config()
            self.assertTrue(cfg["idle_shutdown_enabled"])
            self.assertEqual(cfg["idle_shutdown_minutes"], 5)
            save_cluster_config(cfg)
            with mock.patch.object(mc_cli, "_agent_alive", return_value=False):
                self.assertEqual(mc_cli.main(["idle", "on", "--minutes", "10"]), 0)
                self.assertEqual(load_cluster_config()["idle_shutdown_minutes"], 10)
                self.assertEqual(mc_cli.main(["idle", "7"]), 0)
                self.assertEqual(load_cluster_config()["idle_shutdown_minutes"], 7)
                self.assertEqual(mc_cli.main(["idle", "status"]), 0)
                self.assertEqual(mc_cli.main(["idle", "off"]), 0)
                self.assertFalse(load_cluster_config()["idle_shutdown_enabled"])
        finally:
            os.environ.clear()
            os.environ.update(orig)
            shutil.rmtree(tmp, ignore_errors=True)


class SmartWakeUxTests(unittest.TestCase):
    def test_parse_host_port_and_self_loop_guard(self):
        self.assertEqual(_parse_host_port("100.1.2.3"), ("100.1.2.3", 25565))
        self.assertEqual(_parse_host_port("100.1.2.3:25570"), ("100.1.2.3", 25570))
        self.assertEqual(_parse_host_port("[::1]:25565"), ("::1", 25565))
        self.assertEqual(_parse_host_port("bad host:25565"), ("", 0))
        self.assertTrue(_is_self_loop_target("127.0.0.1", 25565, 25565))
        self.assertTrue(_is_self_loop_target("localhost", 25565, 25565))
        self.assertFalse(_is_self_loop_target("127.0.0.1", 25566, 25565))
        self.assertFalse(_is_self_loop_target("100.1.2.3", 25565, 25565))

    def test_desktop_notification_linux_and_headless(self):
        if os.name == "nt":
            self.skipTest("Linux notify-send branch test")
        with mock.patch.dict(os.environ, {"DISPLAY": ":0"}, clear=False), \
             mock.patch("utils.wake_proxy.shutil.which", return_value="/usr/bin/notify-send"), \
             mock.patch("utils.wake_proxy.subprocess.run") as m_run:
            self.assertTrue(send_desktop_notification("PassMyWorld", "Server online!"))
            m_run.assert_called_once()
            self.assertEqual(m_run.call_args[0][0][0], "/usr/bin/notify-send")
        with mock.patch.dict(os.environ, {}, clear=True), \
             mock.patch("utils.wake_proxy.shutil.which", return_value="/usr/bin/notify-send"):
            self.assertFalse(send_desktop_notification("PassMyWorld", "Server online!"))

    def test_starting_motd_shows_stage_and_elapsed(self):
        tmp = Path(tempfile.mkdtemp(prefix="pmw_motd_"))
        try:
            logs = tmp / "logs"
            logs.mkdir()
            (logs / "latest.log").write_text("Preparing start region for minecraft:overworld\n", encoding="utf-8")
            motd = _build_starting_motd({"server_dir": str(tmp)}, 18.0)
            self.assertIn("18s", motd)
            self.assertIn("Loading world chunks", motd)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_status_and_login_auto_connect_tcp_to_friend_server(self):
        proxy_port = _free_port()
        friend_port = _free_port()
        stop = threading.Event()
        friend_got_login = []
        triggers = []

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", friend_port))
        srv.listen(4)
        srv.settimeout(0.2)

        def _friend_server():
            while not stop.is_set():
                try:
                    c, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with c:
                    try:
                        hs_body = _read_mc_packet(c)
                        hs = parse_handshake_packet(hs_body)
                        if hs["next_state"] == 1:
                            _read_mc_packet(c)
                            doc = {"version": {"name": "1.21.4", "protocol": 769}, "players": {"online": 3, "max": 20}, "description": {"text": "Rahul's SMP"}}
                            c.sendall(build_mc_packet(0x00, encode_mc_string(json.dumps(doc))))
                            ping_pkt = _read_mc_packet(c)
                            pid, off = read_varint_from_bytes(ping_pkt, 0)
                            if pid == 0x01:
                                c.sendall(build_mc_packet(0x01, ping_pkt[off:]))
                        elif hs["next_state"] == 2:
                            login_body = _read_mc_packet(c)
                            friend_got_login.append(login_body)
                            # Reply with Login Disconnect carrying marker proving transparent TCP relay.
                            c.sendall(build_mc_packet(0x00, encode_mc_string(json.dumps({"text": "WELCOME_FROM_FRIEND"}))))
                    except Exception:
                        pass

        t = threading.Thread(target=_friend_server, daemon=True)
        t.start()

        cfg = {
            "enabled": True,
            "node_id": "shivam",
            "mc_port": proxy_port,
            "voicechat_port": 0,
            "wake_on_join": True,
            "wake_auto_connect": True,
            "wake_mode": "local",
            "wake_cooldown_seconds": 60,
        }
        remote = {
            "owner_name": "Rahul",
            "node_id": "rahul",
            "join_hint": f"127.0.0.1:{friend_port}",
            "host": "127.0.0.1",
            "mc_port": friend_port,
            "vc_port": 0,
            "mc_state": "running",
        }
        mgr = WakeProxyManager(
            _FakeMcServer(False),
            cfg_loader=lambda: dict(cfg),
            start_launcher=lambda c, m: (triggers.append(m), (True, "ok"))[1],
            remote_host_resolver=lambda _c: remote,
            runtime_inspector=lambda _c: {"running": False},
            state_dir=Path(tempfile.mkdtemp(prefix="pmw_ac_")),
        )
        try:
            mgr.sync()
            # Status ping relays friend's real MOTD & player count.
            doc, pong = _mc_status_ping(proxy_port, proto=769)
            self.assertEqual(doc["description"]["text"], "Rahul's SMP")
            self.assertEqual(doc["players"]["online"], 3)
            self.assertEqual(pong, struct.pack(">q", 123456789))
            # Login transparently relays to friend without triggering local wake start.
            msg = _mc_login_attempt(proxy_port, player="Shivam", proto=769)
            self.assertEqual(msg, "WELCOME_FROM_FRIEND")
            self.assertEqual(len(friend_got_login), 1)
            self.assertEqual(triggers, [])
        finally:
            stop.set()
            mgr.stop()
            srv.close()
            shutil.rmtree(mgr._state_dir, ignore_errors=True)

    def test_udp_voice_forwarder_relays_both_directions(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe1, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe2:
            probe1.bind(("127.0.0.1", 0))
            local_vc = probe1.getsockname()[1]
            probe2.bind(("127.0.0.1", 0))
            remote_vc = probe2.getsockname()[1]

        remote_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        remote_sock.bind(("127.0.0.1", remote_vc))
        remote_sock.settimeout(2.0)

        def _echo():
            try:
                data, addr = remote_sock.recvfrom(1024)
                remote_sock.sendto(b"ECHO:" + data, addr)
            except OSError:
                pass

        t = threading.Thread(target=_echo, daemon=True)
        t.start()
        fwd = UdpVoiceForwarder()
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.settimeout(2.0)
        try:
            self.assertTrue(fwd.acquire(local_vc, "127.0.0.1", remote_vc))
            client.sendto(b"hello-vc", ("127.0.0.1", local_vc))
            reply, _ = client.recvfrom(1024)
            self.assertEqual(reply, b"ECHO:hello-vc")
        finally:
            fwd.release()
            client.close()
            remote_sock.close()

    def test_relay_tcp_uses_remote_voicechat_port_not_local(self):
        friend_port = _free_port()
        stop = threading.Event()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", friend_port))
        srv.listen(2)
        srv.settimeout(0.2)

        def _accept_and_close():
            while not stop.is_set():
                try:
                    c, _ = srv.accept()
                    c.close()
                except socket.timeout:
                    continue
                except OSError:
                    break

        threading.Thread(target=_accept_and_close, daemon=True).start()
        mgr = WakeProxyManager(_FakeMcServer(False), runtime_inspector=lambda _c: {"running": False})
        client_a, client_b = socket.socketpair()
        client_a.shutdown(socket.SHUT_WR)
        try:
            with mock.patch.object(mgr._vc_forwarder, "acquire", return_value=True) as m_acq, \
                 mock.patch.object(mgr._vc_forwarder, "release") as m_rel:
                ok = mgr._relay_tcp_stream(
                    client_b,
                    b"\x01\x00",
                    {"host": "127.0.0.1", "mc_port": friend_port, "vc_port": 24459},
                    {"mc_port": 25565, "voicechat_port": 24454},
                    is_login=True,
                )
            self.assertTrue(ok)
            m_acq.assert_called_once_with(24459, "127.0.0.1", 24459)
            m_rel.assert_called_once()
        finally:
            stop.set()
            srv.close()
            client_a.close()
            client_b.close()
            mgr.stop()

    def test_wake_cli_auto_connect_and_notify_flags(self):
        tmp = Path(tempfile.mkdtemp(prefix="pmw_wk_flags_"))
        orig = dict(os.environ)
        try:
            os.environ["MC_CLUSTER_STATE_DIR"] = str(tmp)
            os.environ["MC_BASE_STATE_DIR"] = str(tmp / "base")
            os.environ["MCSERVER_PLAIN_UI"] = "1"
            with mock.patch.object(mc_cli, "_agent_alive", return_value=False):
                self.assertEqual(mc_cli.main(["wake", "on", "--no-auto-connect", "--no-notify"]), 0)
                cfg = load_cluster_config()
                self.assertTrue(cfg["wake_on_join"])
                self.assertFalse(cfg["wake_auto_connect"])
                self.assertFalse(cfg["wake_notify"])
        finally:
            os.environ.clear()
            os.environ.update(orig)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_menu_wake_and_idle_toggles(self):
        from utils.cli_lifecycle import _menu_run_wake_idle

        tmp = Path(tempfile.mkdtemp(prefix="pmw_wk_ui_"))
        orig = dict(os.environ)
        try:
            os.environ["MC_CLUSTER_STATE_DIR"] = str(tmp)
            os.environ["MC_BASE_STATE_DIR"] = str(tmp / "base")
            os.environ["MCSERVER_PLAIN_UI"] = "1"
            cfg = load_cluster_config()
            save_cluster_config(cfg)
            picks = ["toggle_wake", "toggle_mode", "toggle_ac", "toggle_notify", "idle_cfg", "10", "idle_cfg", "off", "__back__"]
            with mock.patch.object(mc_cli, "prompt_menu_tui", side_effect=picks), \
                 mock.patch.object(mc_cli, "_agent_alive", return_value=True), \
                 mock.patch.object(mc_cli, "_local_post", return_value=(200, {"ok": True})) as m_post:
                _menu_run_wake_idle(cfg)
            out = load_cluster_config()
            self.assertTrue(out["wake_on_join"])
            self.assertEqual(out["wake_mode"], "crossplay")
            self.assertFalse(out["wake_auto_connect"])
            self.assertFalse(out["wake_notify"])
            self.assertFalse(out["idle_shutdown_enabled"])
            self.assertEqual(out["idle_shutdown_minutes"], 10)
            m_post.assert_called_once()
        finally:
            os.environ.clear()
            os.environ.update(orig)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_default_spawn_wake_start_preserves_pre_sync_backup(self):
        from utils.wake_proxy import _default_spawn_wake_start, get_wake_start_log_path

        tmp = Path(tempfile.mkdtemp(prefix="pmw_wk_log_"))
        orig = dict(os.environ)
        try:
            os.environ["MC_CLUSTER_STATE_DIR"] = str(tmp)
            os.environ["MC_BASE_STATE_DIR"] = str(tmp / "base")
            with mock.patch("utils.wake_proxy.subprocess.Popen") as m_popen:
                ok, msg = _default_spawn_wake_start({"profile_name": "", "wake_providers": ["tailscale", "azure"]}, "crossplay")
            self.assertTrue(ok)
            m_popen.assert_called_once()
            cmd = m_popen.call_args[0][0]
            self.assertIn("on", cmd)
            self.assertIn("crossplay", cmd)
            self.assertEqual(cmd[-2:], ["tailscale", "azure"])
            self.assertNotIn("--no-backup", cmd)
            # Output goes to wake-start.log instead of DEVNULL, and parent closes the handle.
            self.assertEqual(m_popen.call_args.kwargs["env"].get("PYTHONUNBUFFERED"), "1")
            stdout_arg = m_popen.call_args.kwargs.get("stdout")
            self.assertNotEqual(stdout_arg, subprocess.DEVNULL)
            self.assertTrue(stdout_arg.closed)
            self.assertEqual(m_popen.call_args.kwargs.get("stderr"), subprocess.STDOUT)
            log_p = get_wake_start_log_path(tmp / "base")
            self.assertTrue(log_p.is_file())
            self.assertIn("wake-start.log", msg)
            self.assertIn("Wake start crossplay tailscale,azure", log_p.read_text(encoding="utf-8"))

            with mock.patch("utils.wake_proxy.subprocess.Popen") as m_popen2:
                ok2, _ = _default_spawn_wake_start({"profile_name": "", "wake_providers": ["tailscale"]}, "local")
            self.assertTrue(ok2)
            cmd2 = m_popen2.call_args[0][0]
            self.assertEqual(cmd2[-2:], ["on", "local"])
        finally:
            os.environ.clear()
            os.environ.update(orig)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_normalize_wake_providers_and_cli_flag(self):
        from utils.wake_proxy import _WARNED_WAKE_TYPOS, relay_ssh_config_warning

        self.assertEqual(normalize_wake_providers(None), ["playit", "tailscale"])
        self.assertEqual(normalize_wake_providers([]), ["playit", "tailscale"])
        self.assertEqual(normalize_wake_providers("playit.gg, relay, tailscale, playit"), ["playit", "azure", "tailscale"])
        self.assertEqual(normalize_wake_providers("full"), ["playit", "tailscale", "azure"])
        # Typo-only configs fail closed to private 'tailscale' (never silently open public 'playit').
        self.assertEqual(normalize_wake_providers(["tailscal"]), ["tailscale"])
        self.assertEqual(normalize_wake_providers(["Tailscale", "azur"]), ["tailscale"])
        self.assertEqual(normalize_wake_providers(123), ["tailscale"])
        _WARNED_WAKE_TYPOS.clear()
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            self.assertEqual(normalize_wake_providers(["tailscal_warn_test"], warn=True), ["tailscale"])
            self.assertEqual(normalize_wake_providers(["Tailscale", "azur_warn_test"], warn=True), ["tailscale"])
        self.assertIn("tailscal_warn_test", err_buf.getvalue())
        self.assertIn("azur_warn_test", err_buf.getvalue())
        self.assertIn("Falling back to 'tailscale'", err_buf.getvalue())
        with self.assertRaises(ValueError):
            normalize_wake_providers("bogus", strict=True)
        with self.assertRaises(ValueError):
            normalize_wake_providers("playit,bogus", strict=True)
        with self.assertRaises(ValueError):
            normalize_wake_providers("", strict=True)
        self.assertIn("relay_ssh", relay_ssh_config_warning({}))

        tmp = Path(tempfile.mkdtemp(prefix="pmw_wk_provs_"))
        orig = dict(os.environ)
        try:
            os.environ["MC_CLUSTER_STATE_DIR"] = str(tmp)
            os.environ["MC_BASE_STATE_DIR"] = str(tmp / "base")
            os.environ["MCSERVER_PLAIN_UI"] = "1"
            with mock.patch.object(mc_cli, "_agent_alive", return_value=False):
                # Setting providers while mode=local saves them and prints a [NOTE].
                buf_note = io.StringIO()
                with contextlib.redirect_stdout(buf_note):
                    rc_local = mc_cli.main(["wake", "on", "--providers", "tailscale"])
                self.assertEqual(rc_local, 0)
                self.assertEqual(load_cluster_config()["wake_providers"], ["tailscale"])
                self.assertIn("[NOTE]", buf_note.getvalue())

                # Invalid provider fails with exit code 2.
                self.assertEqual(mc_cli.main(["wake", "on", "--providers", "bogus"]), 2)

                # Selecting azure without relay_ssh emits a warning on stderr.
                buf_on = io.StringIO()
                buf_err = io.StringIO()
                with contextlib.redirect_stdout(buf_on), contextlib.redirect_stderr(buf_err):
                    rc_cp = mc_cli.main(["wake", "on", "--mode", "crossplay", "--providers", "tailscale,azure"])
                self.assertEqual(rc_cp, 0)
                self.assertEqual(load_cluster_config()["wake_providers"], ["tailscale", "azure"])
                self.assertIn("providers=tailscale,azure", buf_on.getvalue())
                self.assertIn("relay_ssh", buf_err.getvalue())

                buf_st = io.StringIO()
                buf_st_err = io.StringIO()
                with contextlib.redirect_stdout(buf_st), contextlib.redirect_stderr(buf_st_err):
                    rc_st = mc_cli.main(["wake", "status"])
                self.assertEqual(rc_st, 0)
                self.assertIn("providers=tailscale,azure", buf_st.getvalue())
                self.assertIn("wake-start.log", buf_st.getvalue())
                self.assertIn("relay_ssh", buf_st_err.getvalue())
        finally:
            os.environ.clear()
            os.environ.update(orig)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_menu_wake_providers_selection(self):
        from utils.cli_lifecycle import _menu_run_wake_idle

        tmp = Path(tempfile.mkdtemp(prefix="pmw_wk_pui_"))
        orig = dict(os.environ)
        try:
            os.environ["MC_CLUSTER_STATE_DIR"] = str(tmp)
            os.environ["MC_BASE_STATE_DIR"] = str(tmp / "base")
            os.environ["MCSERVER_PLAIN_UI"] = "1"
            cfg = load_cluster_config()
            save_cluster_config(cfg)
            picks = ["toggle_mode", "wake_providers", "wake_providers", "__back__"]
            prov_picks = [["tailscale"], None]
            with mock.patch.object(mc_cli, "prompt_menu_tui", side_effect=picks), \
                 mock.patch("utils.cli_lifecycle._prompt_providers", side_effect=prov_picks) as m_prov:
                _menu_run_wake_idle(cfg)
            out = load_cluster_config()
            self.assertEqual(out["wake_mode"], "crossplay")
            self.assertEqual(out["wake_providers"], ["tailscale"])
            self.assertEqual(m_prov.call_args_list[0].kwargs.get("default_providers"), ("playit", "tailscale"))
            self.assertEqual(m_prov.call_args_list[1].kwargs.get("default_providers"), ("tailscale",))
        finally:
            os.environ.clear()
            os.environ.update(orig)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_updaters_and_uninstallers_ignore_mc_agent_wake_listener(self):
        repo = Path(__file__).resolve().parent.parent
        for rel in ("update.sh", "linux/uninstall-mch-manager.sh"):
            text = (repo / rel).read_text(encoding="utf-8")
            self.assertIn("pgrep -a -x java", text, rel)
            self.assertIn('grep -qE -- "$jar_regex"', text, rel)
            self.assertIn("ss -tulnp", text, rel)
            self.assertIn("pid=${apid},", text, rel)
            self.assertIn(".mc-wake-proxy.json", text, rel)
        for rel in ("update.bat", "windows/uninstall-mch-manager.bat"):
            text = (repo / rel).read_text(encoding="utf-8")
            self.assertIn("OwningProcess", text, rel)
            self.assertIn("mc_agent\\.py", text, rel)
        upd_bat = (repo / "update.bat").read_text(encoding="utf-8")
        self.assertIn("MCH_UPDATE_SOURCE", upd_bat)
        self.assertIn("Resolve-Path -LiteralPath", upd_bat)

    def test_java_pgrep_double_dash_matches_java_jar_only(self):
        if os.name == "nt" or not shutil.which("pgrep"):
            self.skipTest("Linux pgrep test")
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(10)", "-jar", "pmw-test-server-unique.jar"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            java_out = subprocess.run(["pgrep", "-a", "-x", "java"], capture_output=True, text=True, check=False).stdout
            # python3 process must NOT trigger the Java-only guard.
            r = subprocess.run(
                ["grep", "-qE", "--", "-jar[[:space:]]+.*(pmw-test-server-unique\\.jar)|unix_args\\.txt"],
                input=java_out,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(r.returncode, 0)
            # Real grep -E -- must parse -jar pattern without invalid-option error.
            r2 = subprocess.run(
                ["grep", "-qE", "--", "-jar[[:space:]]+.*(pmw-test-server-unique\\.jar)|unix_args\\.txt"],
                input="123 java -Xmx2G -jar pmw-test-server-unique.jar nogui\n",
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r2.returncode, 0, f"stderr={r2.stderr!r}")
        finally:
            proc.terminate()
            proc.wait(timeout=3)


if __name__ == "__main__":
    unittest.main()
