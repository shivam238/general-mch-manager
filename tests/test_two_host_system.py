from __future__ import annotations

import hashlib
import io
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from socketserver import ThreadingMixIn
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from utils import backup_manager
from utils.cluster_api import handle_cluster_get, handle_cluster_post
from utils.cluster_state import (
    cluster_mutex,
    evaluate_local_start_safety,
    generate_cluster_secret,
    load_ownership,
    save_cluster_config,
    save_ownership,
    sign_cluster_headers,
    verify_cluster_headers,
)
from utils.handover import perform_handover_to_me, recover_ownership
from utils.process_guard import inspect_minecraft_runtime, wait_for_minecraft_stopped
from utils.sync_manifest import (
    apply_staged_sync,
    build_manifest,
    compute_sync_plan,
    sha256_file,
    stage_has_verified_file,
    staging_dir_for,
    verify_manifest_digest,
    write_staged_file_from_stream,
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _populate_sample_server(server_dir: Path, *, level_content: bytes = b"LEVEL_V1") -> None:
    (server_dir / "world" / "region").mkdir(parents=True, exist_ok=True)
    (server_dir / "world" / "level.dat").write_bytes(level_content)
    (server_dir / "world" / "region" / "r.0.0.mca").write_bytes(b"REGION_DATA_" * 100)
    (server_dir / "world" / "session.lock").write_bytes(b"lock")
    (server_dir / "mods").mkdir(parents=True, exist_ok=True)
    (server_dir / "mods" / "Cardboard-26.3.jar").write_bytes(b"MOD_JAR")
    (server_dir / "plugins").mkdir(parents=True, exist_ok=True)
    (server_dir / "plugins" / "ArmouredElytra.jar").write_bytes(b"PLUGIN_JAR")
    (server_dir / "config" / "voicechat").mkdir(parents=True, exist_ok=True)
    (server_dir / "config" / "voicechat" / "voicechat-server.properties").write_text("port=24454\n", encoding="utf-8")
    (server_dir / "EasyAuth").mkdir(parents=True, exist_ok=True)
    (server_dir / "EasyAuth" / "easyauth.db").write_bytes(b"SQLITE_AUTH")
    (server_dir / "sdlinkstorage").mkdir(parents=True, exist_ok=True)
    (server_dir / "sdlinkstorage" / "verifiedaccounts.json").write_text('{"a":1}\n', encoding="utf-8")
    (server_dir / "server.properties").write_text("server-port=25565\nwhite-list=true\n", encoding="utf-8")
    (server_dir / "whitelist.json").write_text('[{"name":"HostA"}]\n', encoding="utf-8")
    (server_dir / "logs").mkdir(parents=True, exist_ok=True)
    (server_dir / "logs" / "latest.log").write_text("ignore log\n", encoding="utf-8")
    (server_dir / "client-pack").mkdir(parents=True, exist_ok=True)
    (server_dir / "client-pack" / "pack.zip").write_bytes(b"CLIENT_PACK")


class _MockServerController:
    def __init__(self, port: int):
        self.port = port
        self.proc: subprocess.Popen | None = None
        self.ready = False
        self.logs = ["[Server thread/INFO]: Done (1.234s)! For help, type \"help\""]

    def is_running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def is_ready(self) -> bool:
        return self.is_running() and self.ready

    def get_pid(self) -> int | None:
        return self.proc.pid if self.proc else None

    def get_uptime_seconds(self) -> int:
        return 15 if self.is_running() else 0

    def get_logs(self, n: int = 50):
        return self.logs[-n:]

    def send_command(self, cmd: str) -> bool:
        self.logs.append(f"> {cmd}")
        return self.is_running()

    def start_mock(self, server_dir: Path) -> None:
        script = (
            "import socket, time, signal, sys\n"
            "s = socket.socket()\n"
            "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
            f"s.bind(('127.0.0.1', {self.port}))\n"
            "s.listen(5)\n"
            "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n"
            "while True:\n"
            "    time.sleep(0.2)\n"
        )
        self.proc = subprocess.Popen(
            [sys.executable, "-c", script],
            cwd=str(server_dir),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        self.ready = True
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                    return
            except OSError:
                time.sleep(0.05)

    def stop(self, timeout_seconds: float = 30.0, force_kill_on_timeout: bool = False) -> bool:
        if self.proc is None:
            return True
        self.proc.terminate()
        self.proc.wait(timeout=timeout_seconds)
        if self.proc.stdin:
            self.proc.stdin.close()
        if self.proc.stdout:
            self.proc.stdout.close()
        self.proc = None
        self.ready = False
        return True


class _TestHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class TwoHostSystemTests(unittest.TestCase):
    def test_verified_tar_backup_and_corruption_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv = root / "server"
            bkp = root / "backups"
            _populate_sample_server(srv)

            arc = backup_manager.create_verified_tar_backup(srv, bkp, keep=3)
            self.assertTrue(arc.is_file())
            self.assertTrue(Path(f"{arc}.sha256").is_file())
            ok, msg = backup_manager.verify_tar_backup(arc)
            self.assertTrue(ok, msg)

            # Corrupt 1 byte inside archive -> must fail verification
            raw = bytearray(arc.read_bytes())
            raw[-10] ^= 0xFF
            arc.write_bytes(bytes(raw))
            ok_bad, _ = backup_manager.verify_tar_backup(arc)
            self.assertFalse(ok_bad)

    def test_backup_restore_recovers_deleted_world(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv = root / "server"
            bkp = root / "backups"
            _populate_sample_server(srv, level_content=b"IMPORTANT_WORLD_SAVE")
            (srv / "start.sh").write_text("#!/bin/bash\n", encoding="utf-8")

            arc = backup_manager.create_verified_tar_backup(srv, bkp, keep=3)
            shutil.rmtree(srv / "world")
            self.assertFalse((srv / "world").exists())

            ok, msg = backup_manager.restore_tar_backup(arc, srv)
            self.assertTrue(ok, msg)
            self.assertEqual((srv / "world" / "level.dat").read_bytes(), b"IMPORTANT_WORLD_SAVE")
            self.assertTrue((srv / "start.sh").is_file())

    def test_manifest_exclusions_and_delta_sync_with_resume_and_corruption_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src_server"
            dst = root / "dst_server"
            _populate_sample_server(src, level_content=b"LEVEL_SRC")
            (src / "start.sh").write_text("linux-only\n", encoding="utf-8")
            _populate_sample_server(dst, level_content=b"LEVEL_OLD")
            (dst / "start.bat").write_text("windows-only\n", encoding="utf-8")
            (dst / "mods" / "old_removed_mod.jar").write_bytes(b"OBSOLETE")

            manifest = build_manifest(src)
            self.assertTrue(verify_manifest_digest(manifest))
            files = manifest["files"]
            # Exclusions respected
            self.assertNotIn("logs/latest.log", files)
            self.assertNotIn("client-pack/pack.zip", files)
            self.assertNotIn("world/session.lock", files)
            self.assertNotIn("start.sh", files)
            # Persistent files included
            self.assertIn("world/level.dat", files)
            self.assertIn("mods/Cardboard-26.3.jar", files)
            self.assertIn("plugins/ArmouredElytra.jar", files)
            self.assertIn("EasyAuth/easyauth.db", files)
            self.assertIn("sdlinkstorage/verifiedaccounts.json", files)
            self.assertIn("server.properties", files)
            self.assertIn("whitelist.json", files)

            plan = compute_sync_plan(manifest, dst)
            dl_paths = [x["path"] for x in plan["to_download"]]
            self.assertEqual(dl_paths, ["world/level.dat"])
            self.assertIn("mods/old_removed_mod.jar", plan["to_delete"])
            self.assertIn("mods/Cardboard-26.3.jar", plan["unchanged"])

            tid = "xfer-test-1"
            stage_root = staging_dir_for(dst, tid)
            # Corrupted stream must fail and leave live dst untouched
            with self.assertRaises(RuntimeError):
                write_staged_file_from_stream(
                    stage_root,
                    "world/level.dat",
                    files["world/level.dat"]["size"],
                    files["world/level.dat"]["sha256"],
                    [b"BAD_BYTES"],
                )
            self.assertEqual((dst / "world" / "level.dat").read_bytes(), b"LEVEL_OLD")

            # Interrupted stream (incomplete length) must fail safely
            with self.assertRaises(RuntimeError):
                write_staged_file_from_stream(
                    stage_root,
                    "world/level.dat",
                    files["world/level.dat"]["size"],
                    files["world/level.dat"]["sha256"],
                    [b"LEV"],
                )
            self.assertFalse(stage_has_verified_file(stage_root, "world/level.dat", files["world/level.dat"]["size"], files["world/level.dat"]["sha256"]))

            # Complete valid stream + atomic apply
            write_staged_file_from_stream(
                stage_root,
                "world/level.dat",
                files["world/level.dat"]["size"],
                files["world/level.dat"]["sha256"],
                [b"LEVEL_SRC"],
            )
            ok_apply, apply_msg = apply_staged_sync(dst, tid, manifest, plan)
            self.assertTrue(ok_apply, apply_msg)
            self.assertEqual((dst / "world" / "level.dat").read_bytes(), b"LEVEL_SRC")
            self.assertFalse((dst / "mods" / "old_removed_mod.jar").exists())
            self.assertTrue((dst / "start.bat").is_file())  # machine-local preserved!

    def test_fail_closed_ownership_hmac_and_mutex(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.environ["MC_CLUSTER_STATE_DIR"] = tmp
            try:
                secret = generate_cluster_secret()
                cfg = save_cluster_config({
                    "enabled": True,
                    "cluster_id": "test-smp",
                    "node_id": "host-b",
                    "node_name": "HostB",
                    "smp_root": tmp,
                    "server_dir": str(Path(tmp) / "srv"),
                    "backups_dir": str(Path(tmp) / "bkp"),
                    "cluster_secret": secret,
                    "peers": {"host-a": {"name": "HostA", "endpoints": ["127.0.0.1:59999"]}},
                })
                own = load_ownership(cfg)
                own["owner_id"] = "host-a"
                own["owner_name"] = "HostA"
                save_ownership(own)

                # Fail-closed: cannot start locally when peer is owner (even if peer is unreachable)
                safety = evaluate_local_start_safety(cfg, own, {"running": False})
                self.assertFalse(safety["can_start"])
                self.assertTrue(safety["needs_handover"])

                # Interrupted transfer_state must fail closed
                own["owner_id"] = "host-b"
                own["transfer_state"] = "transferring"
                save_ownership(own)
                safety2 = evaluate_local_start_safety(cfg, own, {"running": False})
                self.assertFalse(safety2["can_start"])

                # HMAC authentication check
                hdrs = sign_cluster_headers(secret, "POST", "/v1/cluster/handover/prepare", b"{}", sender_id="host-b")
                ok_h, _ = verify_cluster_headers(secret, "POST", "/v1/cluster/handover/prepare", hdrs, b"{}")
                self.assertTrue(ok_h)
                ok_bad, _ = verify_cluster_headers(secret, "POST", "/v1/cluster/handover/prepare", hdrs, b'{"tampered":1}')
                self.assertFalse(ok_bad)

                # Exclusive cluster mutex blocks concurrent acquisition
                with cluster_mutex(timeout_seconds=1.0):
                    with self.assertRaises(TimeoutError):
                        with cluster_mutex(timeout_seconds=0.3):
                            pass
            finally:
                os.environ.pop("MC_CLUSTER_STATE_DIR", None)

    def test_end_to_end_two_host_handover_roundtrip_and_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = generate_cluster_secret()

            dir_a = root / "node_a"
            srv_a = dir_a / "smp" / "server"
            bkp_a = dir_a / "smp" / "backups"
            state_a = dir_a / "state"
            _populate_sample_server(srv_a, level_content=b"WORLD_FROM_HOSTA_V1")
            (srv_a / "start.sh").write_text("#!/bin/bash\n# fedora\n", encoding="utf-8")

            dir_b = root / "node_b"
            srv_b = dir_b / "smp" / "server"
            bkp_b = dir_b / "smp" / "backups"
            state_b = dir_b / "state"
            srv_b.mkdir(parents=True, exist_ok=True)
            bkp_b.mkdir(parents=True, exist_ok=True)
            (srv_b / "start.bat").write_text("@echo off\nREM windows\n", encoding="utf-8")

            port_a = _free_port()
            port_b = _free_port()
            mc_port_a = _free_port()
            mc_port_b = _free_port()
            ctrl_a = _MockServerController(mc_port_a)
            ctrl_b = _MockServerController(mc_port_b)

            cfg_a = {
                "enabled": True,
                "cluster_id": "my-smp",
                "node_id": "host-a",
                "node_name": "HostA",
                "os": "linux",
                "smp_root": str(dir_a / "smp"),
                "server_dir": str(srv_a),
                "backups_dir": str(bkp_a),
                "server_jar": "fabric-server-launch.jar",
                "tmux_session": "",
                "mc_port": mc_port_a,
                "voicechat_port": 24454,
                "agent_port": port_a,
                "cluster_secret": secret,
                "backup_retention": 5,
                "peers": {"host-b": {"name": "HostB", "endpoints": [f"127.0.0.1:{port_b}"]}},
            }
            cfg_b = {
                "enabled": True,
                "cluster_id": "my-smp",
                "node_id": "host-b",
                "node_name": "HostB",
                "os": "windows",
                "smp_root": str(dir_b / "smp"),
                "server_dir": str(srv_b),
                "backups_dir": str(bkp_b),
                "server_jar": "fabric-server-launch.jar",
                "tmux_session": "",
                "mc_port": mc_port_b,
                "voicechat_port": 24454,
                "agent_port": port_b,
                "cluster_secret": secret,
                "backup_retention": 5,
                "peers": {"host-a": {"name": "HostA", "endpoints": [f"127.0.0.1:{port_a}"]}},
            }

            os.environ["MC_CLUSTER_STATE_DIR"] = str(state_a)
            save_cluster_config(cfg_a)
            own_a = load_ownership(cfg_a)
            own_a["owner_id"] = "host-a"
            own_a["owner_name"] = "HostA"
            save_ownership(own_a)

            os.environ["MC_CLUSTER_STATE_DIR"] = str(state_b)
            save_cluster_config(cfg_b)
            own_b = load_ownership(cfg_b)
            own_b["owner_id"] = "host-a"
            own_b["owner_name"] = "HostA"
            save_ownership(own_b)

            def make_handler(node_state_dir: Path, ctrl):
                class H(BaseHTTPRequestHandler):
                    def log_message(self, *args):
                        return

                    def do_GET(self):
                        os.environ["MC_CLUSTER_STATE_DIR"] = str(node_state_dir)
                        if handle_cluster_get(self, self.path, ctrl):
                            return
                        self.send_response(404)
                        self.end_headers()

                    def do_POST(self):
                        os.environ["MC_CLUSTER_STATE_DIR"] = str(node_state_dir)
                        if handle_cluster_post(self, self.path, ctrl):
                            return
                        self.send_response(404)
                        self.end_headers()
                return H

            # Note: since os.environ is process-global, run HTTP handlers with isolated state helper
            # by running the two peer servers in subprocesses OR overriding get_cluster_state_dir per thread!
            local_tl = threading.local()
            import utils.cluster_state as cs_mod
            orig_get_state_dir = cs_mod.get_cluster_state_dir

            def thread_scoped_state_dir():
                override = getattr(local_tl, "state_dir", None)
                if override is not None:
                    override.mkdir(parents=True, exist_ok=True)
                    return override
                return orig_get_state_dir()

            with mock.patch.object(cs_mod, "get_cluster_state_dir", side_effect=thread_scoped_state_dir), \
                 mock.patch("utils.handover._stop_local_minecraft_for_handover") as mock_stop:

                def stop_side_effect(cfg, mc_controller=None, log_cb=None):
                    if mc_controller is not None and mc_controller.is_running():
                        mc_controller.stop()
                    return True, "Mock stopped"

                mock_stop.side_effect = stop_side_effect

                def make_scoped_handler(node_state_dir: Path, ctrl):
                    class H(BaseHTTPRequestHandler):
                        def log_message(self, *args):
                            return

                        def do_GET(self):
                            local_tl.state_dir = node_state_dir
                            try:
                                if handle_cluster_get(self, self.path, ctrl):
                                    return
                                self.send_response(404)
                                self.end_headers()
                            finally:
                                local_tl.state_dir = None

                        def do_POST(self):
                            local_tl.state_dir = node_state_dir
                            try:
                                if handle_cluster_post(self, self.path, ctrl):
                                    return
                                self.send_response(404)
                                self.end_headers()
                            finally:
                                local_tl.state_dir = None
                    return H

                srv_http_a = _TestHTTPServer(("127.0.0.1", port_a), make_scoped_handler(state_a, ctrl_a))
                srv_http_b = _TestHTTPServer(("127.0.0.1", port_b), make_scoped_handler(state_b, ctrl_b))
                threading.Thread(target=srv_http_a.serve_forever, daemon=True).start()
                threading.Thread(target=srv_http_b.serve_forever, daemon=True).start()

                try:
                    # 1. Node A starts mock MC server
                    ctrl_a.start_mock(srv_a)
                    self.assertTrue(ctrl_a.is_running())

                    # 2. Node B requests handover (HostA -> HostB)
                    local_tl.state_dir = state_b
                    ok1, msg1, new_own_b = perform_handover_to_me(cfg_b)
                    self.assertTrue(ok1, msg1)
                    self.assertEqual(new_own_b["owner_id"], "host-b")
                    self.assertEqual(new_own_b["epoch"], 2)
                    self.assertFalse(ctrl_a.is_running())
                    self.assertEqual((srv_b / "world" / "level.dat").read_bytes(), b"WORLD_FROM_HOSTA_V1")
                    self.assertTrue((srv_b / "start.bat").is_file())
                    self.assertFalse((srv_b / "start.sh").exists())
                    self.assertTrue(any(bkp_a.glob("minecraft-server-*.tar.gz")))

                    # 3. Verify Node A is blocked from starting now
                    local_tl.state_dir = state_a
                    own_a_after = load_ownership(cfg_a)
                    self.assertEqual(own_a_after["owner_id"], "host-b")
                    safety_a = evaluate_local_start_safety(cfg_a, own_a_after, {"running": False})
                    self.assertFalse(safety_a["can_start"])
                    self.assertTrue(safety_a["needs_handover"])

                    # 4. Node B runs, mutates world & adds/deletes files, then Node A takes hosting back!
                    ctrl_b.start_mock(srv_b)
                    (srv_b / "world" / "level.dat").write_bytes(b"WORLD_FROM_HOSTB_V2")
                    (srv_b / "plugins" / "NewPlugin.jar").write_bytes(b"NEW_PLUGIN")
                    (srv_b / "mods" / "Cardboard-26.3.jar").unlink()

                    local_tl.state_dir = state_a
                    ok2, msg2, new_own_a = perform_handover_to_me(cfg_a)
                    self.assertTrue(ok2, msg2)
                    self.assertEqual(new_own_a["owner_id"], "host-a")
                    self.assertEqual(new_own_a["epoch"], 3)
                    self.assertFalse(ctrl_b.is_running())
                    self.assertEqual((srv_a / "world" / "level.dat").read_bytes(), b"WORLD_FROM_HOSTB_V2")
                    self.assertTrue((srv_a / "plugins" / "NewPlugin.jar").is_file())
                    self.assertFalse((srv_a / "mods" / "Cardboard-26.3.jar").exists())
                    self.assertTrue((srv_a / "start.sh").is_file())
                    self.assertTrue(any(bkp_b.glob("minecraft-server-*.tar.gz")))

                    # 5. Break-glass recovery MUST refuse while peer is online
                    local_tl.state_dir = state_b
                    ok_rec_refused, rec_msg, _ = recover_ownership(cfg_b, confirm_peer_offline=True)
                    self.assertFalse(ok_rec_refused)
                    self.assertIn("ONLINE", rec_msg)

                    # 6. Once Node A agent stops, recovery requires --confirm-peer-offline
                    srv_http_a.shutdown()
                    srv_http_a.server_close()
                    ok_rec_noflag, _, _ = recover_ownership(cfg_b, confirm_peer_offline=False)
                    self.assertFalse(ok_rec_noflag)
                    ok_rec_ok, _, rec_own = recover_ownership(cfg_b, confirm_peer_offline=True)
                    self.assertTrue(ok_rec_ok)
                    self.assertEqual(rec_own["owner_id"], "host-b")
                    self.assertEqual(rec_own["epoch"], 4)
                finally:
                    srv_http_a.shutdown()
                    srv_http_a.server_close()
                    srv_http_b.shutdown()
                    srv_http_b.server_close()
                    os.environ.pop("MC_CLUSTER_STATE_DIR", None)

    def test_java_process_guard_detects_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = _free_port()
            ctrl = _MockServerController(p)
            ctrl.start_mock(Path(tmp))
            rt_up = inspect_minecraft_runtime(tmp, server_jar="none.jar", tmux_session="", mc_port=p)
            self.assertTrue(rt_up["tcp_port_open"])
            self.assertTrue(rt_up["running"])
            ctrl.stop()
            ok_stopped, rt_down = wait_for_minecraft_stopped(tmp, server_jar="none.jar", tmux_session="", mc_port=p, timeout_seconds=10.0)
            self.assertTrue(ok_stopped)
            self.assertFalse(rt_down["tcp_port_open"])

    def test_interrupted_handover_is_idempotent_and_safe(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = generate_cluster_secret()
            dir_a = root / "node_a"
            srv_a = dir_a / "smp" / "server"
            bkp_a = dir_a / "smp" / "backups"
            state_a = dir_a / "state"
            _populate_sample_server(srv_a, level_content=b"WORLD_A")

            dir_b = root / "node_b"
            srv_b = dir_b / "smp" / "server"
            bkp_b = dir_b / "smp" / "backups"
            state_b = dir_b / "state"
            _populate_sample_server(srv_b, level_content=b"WORLD_B_VALID")

            port_a = _free_port()
            cfg_a = {
                "enabled": True,
                "cluster_id": "my-smp",
                "node_id": "host-a",
                "node_name": "HostA",
                "os": "linux",
                "smp_root": str(dir_a / "smp"),
                "server_dir": str(srv_a),
                "backups_dir": str(bkp_a),
                "server_jar": "fabric-server-launch.jar",
                "tmux_session": "",
                "mc_port": _free_port(),
                "voicechat_port": 24454,
                "agent_port": port_a,
                "cluster_secret": secret,
                "backup_retention": 5,
                "peers": {},
            }
            cfg_b = {
                "enabled": True,
                "cluster_id": "my-smp",
                "node_id": "host-b",
                "node_name": "HostB",
                "os": "windows",
                "smp_root": str(dir_b / "smp"),
                "server_dir": str(srv_b),
                "backups_dir": str(bkp_b),
                "server_jar": "fabric-server-launch.jar",
                "tmux_session": "",
                "mc_port": _free_port(),
                "voicechat_port": 24454,
                "agent_port": _free_port(),
                "cluster_secret": secret,
                "backup_retention": 5,
                "peers": {"host-a": {"name": "HostA", "endpoints": [f"127.0.0.1:{port_a}"]}},
            }

            import utils.cluster_state as cs_mod
            local_tl = threading.local()
            orig_get_state_dir = cs_mod.get_cluster_state_dir

            def thread_scoped_state_dir():
                override = getattr(local_tl, "state_dir", None)
                if override is not None:
                    override.mkdir(parents=True, exist_ok=True)
                    return override
                return orig_get_state_dir()

            with mock.patch.dict(os.environ, {"MC_BASE_STATE_DIR": str(root / "base_state")}), \
                 mock.patch.object(cs_mod, "get_cluster_state_dir", side_effect=thread_scoped_state_dir):
                local_tl.state_dir = state_a
                save_cluster_config(cfg_a)
                own_a = load_ownership(cfg_a)
                own_a["owner_id"] = "host-a"
                save_ownership(own_a)

                local_tl.state_dir = state_b
                save_cluster_config(cfg_b)
                own_b = load_ownership(cfg_b)
                own_b["owner_id"] = "host-a"
                save_ownership(own_b)

                ctrl_a = _MockServerController(cfg_a["mc_port"])

                class H(BaseHTTPRequestHandler):
                    def log_message(self, *args):
                        return

                    def do_GET(self):
                        local_tl.state_dir = state_a
                        try:
                            if handle_cluster_get(self, self.path, ctrl_a):
                                return
                            self.send_response(404)
                            self.end_headers()
                        finally:
                            local_tl.state_dir = None

                    def do_POST(self):
                        local_tl.state_dir = state_a
                        try:
                            if handle_cluster_post(self, self.path, ctrl_a):
                                return
                            self.send_response(404)
                            self.end_headers()
                        finally:
                            local_tl.state_dir = None

                srv_http_a = _TestHTTPServer(("127.0.0.1", port_a), H)
                threading.Thread(target=srv_http_a.serve_forever, daemon=True).start()
                try:
                    # Simulate network drop on first download attempt
                    from utils import handover as ho_mod
                    orig_dl = ho_mod._download_file_verified

                    def failing_dl(*args, **kwargs):
                        raise ConnectionResetError("Simulated WiFi drop mid-sync")

                    local_tl.state_dir = state_b
                    with mock.patch.object(ho_mod, "_download_file_verified", side_effect=failing_dl):
                        ok_fail, msg_fail, _ = perform_handover_to_me(cfg_b)
                        self.assertFalse(ok_fail)
                        self.assertIn("NOT modified", msg_fail)

                    # Verify Node B's existing world was NEVER overwritten and Node A still owns lease
                    self.assertEqual((srv_b / "world" / "level.dat").read_bytes(), b"WORLD_B_VALID")
                    local_tl.state_dir = state_a
                    self.assertEqual(load_ownership(cfg_a)["owner_id"], "host-a")
                    self.assertEqual(load_ownership(cfg_a)["transfer_state"], "transferring")

                    # Retry handover cleanly -> idempotent prepare + completion succeeds!
                    local_tl.state_dir = state_b
                    ok_retry, msg_retry, own_retry = perform_handover_to_me(cfg_b)
                    self.assertTrue(ok_retry, msg_retry)
                    self.assertEqual(own_retry["owner_id"], "host-b")
                    self.assertEqual(own_retry["epoch"], 2)
                    self.assertEqual((srv_b / "world" / "level.dat").read_bytes(), b"WORLD_A")
                finally:
                    srv_http_a.shutdown()
                    srv_http_a.server_close()

    def test_cli_pair_init_join_and_status_isolated(self):
        import mc_cli
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            s_a = root / "state_a"
            s_b = root / "state_b"
            srv_a = root / "smp_a" / "server"
            bkp_a = root / "smp_a" / "backups"
            _populate_sample_server(srv_a)

            env_a = os.environ.copy()
            env_a["MC_CLUSTER_STATE_DIR"] = str(s_a)
            env_a["PYTHONPATH"] = str(REPO_ROOT)

            # Initialize pairing on Node A (mocking agent start so we don't spawn long-lived daemon)
            os.environ["MC_CLUSTER_STATE_DIR"] = str(s_a)
            try:
                cfg_a = save_cluster_config({
                    "enabled": False,
                    "node_id": "host-a",
                    "node_name": "HostA",
                    "smp_root": str(root / "smp_a"),
                    "server_dir": str(srv_a),
                    "backups_dir": str(bkp_a),
                })
                buf = io.StringIO()
                with mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "Mock")), \
                     mock.patch.object(mc_cli, "collect_tailscale_info", return_value={"ipv4": "100.64.0.1"}), \
                     mock.patch("sys.stdout", buf):
                    rc = mc_cli.main(["pair-init", "--my-ip", "100.64.0.1", "--peer-ip", "100.64.0.2"])
                    self.assertEqual(rc, 0)
                out = buf.getvalue()
                token_line = [ln for ln in out.splitlines() if "MCHOST-PAIR-v1:" in ln][0]
                token = token_line.split('"')[1]

                os.environ["MC_CLUSTER_STATE_DIR"] = str(s_b)
                with mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "Mock")):
                    rc2 = mc_cli.main(["pair-join", token, "--smp-root", str(root / "smp_b")])
                    self.assertEqual(rc2, 0)
                rc3 = mc_cli.main(["status"])
                self.assertEqual(rc3, 0)
            finally:
                os.environ.pop("MC_CLUSTER_STATE_DIR", None)

    def test_agent_subprocess_lifecycle_local_on_console_off_backup(self):
        import mc_cli
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            smp_root = root / "smp"
            srv_dir = smp_root / "server"
            bkp_dir = smp_root / "backups"
            _populate_sample_server(srv_dir)
            (srv_dir / "eula.txt").write_text("eula=true\n", encoding="utf-8")

            mc_port = _free_port()
            agent_port = _free_port()

            # Mock start script that binds mc_port, logs Minecraft Done line, and exits cleanly on "stop"
            mock_py = srv_dir / "mock_mc.py"
            mock_py.write_text(
                "import socket, sys\n"
                "s = socket.socket()\n"
                "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
                f"s.bind(('127.0.0.1', {mc_port}))\n"
                "s.listen(5)\n"
                "print('[Server thread/INFO]: Done (0.500s)! For help, type \"help\"', flush=True)\n"
                "for line in sys.stdin:\n"
                "    cmd = line.strip()\n"
                "    print(f'CMD:{cmd}', flush=True)\n"
                "    if cmd == 'stop':\n"
                "        break\n"
                "s.close()\n",
                encoding="utf-8",
            )
            if os.name == "nt":
                start_bat = srv_dir / "start.bat"
                start_bat.write_text(
                    "@echo off\r\n"
                    f'"{sys.executable}" -u "%~dp0mock_mc.py"\r\n',
                    encoding="utf-8",
                )
            else:
                start_sh = srv_dir / "start.sh"
                start_sh.write_text(
                    "#!/usr/bin/env bash\n"
                    f'exec "{sys.executable}" -u "$(dirname "$0")/mock_mc.py"\n',
                    encoding="utf-8",
                )
                start_sh.chmod(0o755)

            os.environ["MC_CLUSTER_STATE_DIR"] = str(state_dir)
            try:
                cfg = save_cluster_config({
                    "enabled": False,
                    "node_id": "test-node",
                    "node_name": "TestNode",
                    "smp_root": str(smp_root),
                    "server_dir": str(srv_dir),
                    "backups_dir": str(bkp_dir),
                    "mc_port": mc_port,
                    "agent_port": agent_port,
                    "allow_console": True,
                })

                env = os.environ.copy()
                env["MC_CLUSTER_STATE_DIR"] = str(state_dir)
                env["MC_AGENT_PORT"] = str(agent_port)
                env["PYTHONPATH"] = str(REPO_ROOT)

                agent_proc = subprocess.Popen(
                    [sys.executable, str(REPO_ROOT / "mc_agent.py")],
                    cwd=str(REPO_ROOT),
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                )
                try:
                    # Wait for agent ready
                    deadline = time.monotonic() + 8.0
                    while time.monotonic() < deadline:
                        if mc_cli._agent_alive(cfg):
                            break
                        time.sleep(0.1)
                    self.assertTrue(mc_cli._agent_alive(cfg))

                    # Start mock MC via mc_cli
                    self.assertEqual(mc_cli.main(["on", "local"]), 0)
                    c_st, st = mc_cli._local_get(cfg, "/v1/local/status")
                    self.assertEqual(c_st, 200)
                    self.assertTrue(st["managed_running"])

                    # Send console command
                    c_cmd, cmd_r = mc_cli._local_post(cfg, "/v1/local/console/send", {"cmd": "list"})
                    self.assertEqual(c_cmd, 200)
                    self.assertTrue(cmd_r["ok"])
                    time.sleep(0.2)
                    c_logs, logs_r = mc_cli._local_get(cfg, "/v1/local/console/logs?n=20")
                    self.assertEqual(c_logs, 200)
                    self.assertTrue(any("CMD:list" in ln for ln in logs_r["logs"]))

                    # Graceful stop via mc_cli
                    with mock.patch("builtins.input", return_value="N"):
                        self.assertEqual(mc_cli.main(["off"]), 0)
                    c_st2, st2 = mc_cli._local_get(cfg, "/v1/local/status")
                    self.assertFalse(st2["managed_running"])
                    self.assertFalse(st2["runtime"]["tcp_port_open"])

                    # Console MUST be blocked when allow_console is False (or on Windows default)
                    cfg_blocked = dict(cfg)
                    cfg_blocked["allow_console"] = False
                    save_cluster_config(cfg_blocked)
                    self.assertNotEqual(mc_cli.main(["console"]), 0)
                    c_blk_s, _ = mc_cli._local_post(cfg_blocked, "/v1/local/console/send", {"cmd": "list"})
                    c_blk_l, _ = mc_cli._local_get(cfg_blocked, "/v1/local/console/logs?n=20")
                    self.assertEqual(c_blk_s, 403)
                    self.assertEqual(c_blk_l, 403)
                    with mock.patch("platform.system", return_value="Windows"):
                        from utils.cluster_state import is_console_allowed
                        self.assertFalse(is_console_allowed({"node_id": "host-b"}))

                    # Manual verified backup via mc_cli
                    self.assertEqual(mc_cli.main(["backup"]), 0)
                    self.assertTrue(any(bkp_dir.glob("minecraft-server-*.tar.gz")))
                finally:
                    agent_proc.terminate()
                    agent_proc.wait(timeout=5)
                    if agent_proc.stdout:
                        agent_proc.stdout.close()
            finally:
                os.environ.pop("MC_CLUSTER_STATE_DIR", None)

    def test_cloud_sync_offline_peer_handover_and_fail_closed(self):
        import mc_cli
        from utils import cloud_sync
        from urllib.parse import urlparse

        # In-memory mock of Azure Blob container + Cloudflare Durable Object state machine
        blobs: dict[str, bytes] = {}
        do_state = {
            "cluster_id": "test-cloud-smp",
            "epoch": 0,
            "owner_id": "",
            "owner_name": "",
            "mc_state": "stopped",
            "sync_state": "uninitialized",
            "manifest_sha256": "",
        }

        class FakeResp:
            def __init__(self, code: int, body: bytes = b"", headers: dict | None = None):
                self.status_code = code
                self._body = body
                self.content = body
                self.text = body.decode("utf-8", errors="replace")
                self.headers = headers or {}

            def json(self):
                return json.loads(self._body.decode("utf-8"))

            def iter_content(self, chunk_size: int = 65536):
                for i in range(0, len(self._body), chunk_size):
                    yield self._body[i:i + chunk_size]

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def fake_do_request(cfg, method, action, payload=None, timeout=10.0):
            if action == "state":
                return True, 200, {"ok": True, "state": dict(do_state)}
            if action == "acquire":
                req_id = payload["requester_id"]
                if do_state["epoch"] > 0 and do_state["owner_id"] != req_id:
                    if do_state["mc_state"] == "running":
                        return False, 409, {"ok": False, "msg": "Running on other host", "state": dict(do_state)}
                    if do_state["sync_state"] != "synced":
                        return False, 409, {"ok": False, "msg": "Unsynced state", "state": dict(do_state)}
                do_state["epoch"] += 1
                do_state["owner_id"] = req_id
                do_state["owner_name"] = payload.get("requester_name", req_id)
                do_state["mc_state"] = "running"
                do_state["sync_state"] = "dirty"
                return True, 200, {"ok": True, "state": dict(do_state)}
            if action == "mark-stopped":
                do_state["mc_state"] = "stopped"
                return True, 200, {"ok": True, "state": dict(do_state)}
            if action == "mark-synced":
                do_state["epoch"] += 1
                do_state["owner_id"] = payload["node_id"]
                do_state["owner_name"] = payload.get("node_name", payload["node_id"])
                do_state["mc_state"] = "stopped"
                do_state["sync_state"] = "synced"
                do_state["manifest_sha256"] = payload["manifest_sha256"]
                return True, 200, {"ok": True, "state": dict(do_state)}
            return False, 404, {"ok": False}

        def fake_blob_list(_sas_url):
            return {k: len(v) for k, v in blobs.items() if k.startswith("objects/")}

        def fake_req(method, url, **kwargs):
            p = urlparse(url)
            parts = p.path.strip("/").split("/", 1)
            bname = parts[1] if len(parts) > 1 else ""
            if method == "PUT":
                blobs[bname] = kwargs.get("data") or b""
                return FakeResp(201)
            if method == "GET":
                if bname not in blobs:
                    return FakeResp(404)
                return FakeResp(200, blobs[bname], {"Content-Length": str(len(blobs[bname]))})
            if method == "HEAD":
                if bname not in blobs:
                    return FakeResp(404)
                return FakeResp(200, b"", {"Content-Length": str(len(blobs[bname]))})
            return FakeResp(400)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = generate_cluster_secret()
            srv_a = root / "a" / "server"
            bkp_a = root / "a" / "backups"
            st_a = root / "a" / "state"
            _populate_sample_server(srv_a, level_content=b"CLOUD_WORLD_V1")

            srv_b = root / "b" / "server"
            bkp_b = root / "b" / "backups"
            st_b = root / "b" / "state"
            srv_b.mkdir(parents=True, exist_ok=True)
            bkp_b.mkdir(parents=True, exist_ok=True)

            cfg_a = {
                "enabled": True,
                "cluster_id": "test-cloud-smp",
                "node_id": "host-a",
                "node_name": "HostA",
                "smp_root": str(root / "a"),
                "server_dir": str(srv_a),
                "backups_dir": str(bkp_a),
                "server_jar": "fabric-server-launch.jar",
                "tmux_session": "",
                "mc_port": _free_port(),
                "agent_port": _free_port(),
                "cluster_secret": secret,
                "cloud_coordinator_url": "https://mock.workers.dev",
                "cloud_blob_sas_url": "https://mock.blob.core.windows.net/test?sv=1",
                "peers": {"host-b": {"name": "HostB", "endpoints": ["127.0.0.1:59998"]}},
            }
            cfg_b = {
                "enabled": True,
                "cluster_id": "test-cloud-smp",
                "node_id": "host-b",
                "node_name": "HostB",
                "smp_root": str(root / "b"),
                "server_dir": str(srv_b),
                "backups_dir": str(bkp_b),
                "server_jar": "fabric-server-launch.jar",
                "tmux_session": "",
                "mc_port": _free_port(),
                "agent_port": _free_port(),
                "cluster_secret": secret,
                "cloud_coordinator_url": "https://mock.workers.dev",
                "cloud_blob_sas_url": "https://mock.blob.core.windows.net/test?sv=1",
                "peers": {"host-a": {"name": "HostA", "endpoints": ["127.0.0.1:59999"]}},
            }

            class FakeSession:
                def get(self, u, **kw):
                    return fake_req("GET", u, **kw)

                def put(self, u, **kw):
                    return fake_req("PUT", u, **kw)

                def head(self, u, **kw):
                    return fake_req("HEAD", u, **kw)

            with mock.patch.object(cloud_sync, "_do_request", side_effect=fake_do_request), \
                 mock.patch.object(cloud_sync, "_list_existing_object_blobs", side_effect=fake_blob_list), \
                 mock.patch.object(cloud_sync, "_http_session", return_value=FakeSession()), \
                 mock.patch.object(cloud_sync.requests, "get", side_effect=lambda u, **kw: fake_req("GET", u, **kw)), \
                 mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "OK")):

                # 1. Node A seeds cloud
                os.environ["MC_CLUSTER_STATE_DIR"] = str(st_a)
                save_cluster_config(cfg_a)
                ok_push, msg_push, st_pushed = cloud_sync.push_server_to_cloud(cfg_a)
                self.assertTrue(ok_push, msg_push)
                self.assertEqual(st_pushed["sync_state"], "synced")

                # 2. Node B runs pre-start while Node A is completely OFFLINE -> pulls from cloud and acquires!
                os.environ["MC_CLUSTER_STATE_DIR"] = str(st_b)
                save_cluster_config(cfg_b)
                rc_pre = mc_cli.cmd_pre_start(cfg_b)
                self.assertEqual(rc_pre, 0)
                self.assertEqual((srv_b / "world" / "level.dat").read_bytes(), b"CLOUD_WORLD_V1")
                self.assertEqual(do_state["owner_id"], "host-b")
                self.assertEqual(do_state["mc_state"], "running")

                # 3. While Node B is running (dirty/running in DO) and unreachable, Node A MUST be blocked!
                os.environ["MC_CLUSTER_STATE_DIR"] = str(st_a)
                rc_blocked = mc_cli.cmd_pre_start(cfg_a)
                self.assertNotEqual(rc_blocked, 0)

                # 4. Node B updates world, stops, and pushes to cloud -> Node A can now start while Node B is OFF!
                (srv_b / "world" / "level.dat").write_bytes(b"CLOUD_WORLD_V2_FROM_HOSTB")
                os.environ["MC_CLUSTER_STATE_DIR"] = str(st_b)
                rc_stop = mc_cli.cmd_post_stop(cfg_b)
                self.assertEqual(rc_stop, 0)
                self.assertEqual(do_state["sync_state"], "synced")

                os.environ["MC_CLUSTER_STATE_DIR"] = str(st_a)
                rc_a_start = mc_cli.cmd_pre_start(cfg_a)
                self.assertEqual(rc_a_start, 0)
                self.assertEqual((srv_a / "world" / "level.dat").read_bytes(), b"CLOUD_WORLD_V2_FROM_HOSTB")
                self.assertEqual(do_state["owner_id"], "host-a")
                os.environ.pop("MC_CLUSTER_STATE_DIR", None)

    def test_cloud_cleanup_prunes_only_unreferenced_old_blobs(self):
        from utils import cloud_sync
        from urllib.parse import urlparse

        blobs: dict[str, bytes] = {}
        mtimes: dict[str, float] = {}
        clock = [1000.0]
        do_state = {
            "cluster_id": "test-gc",
            "epoch": 1,
            "owner_id": "host-a",
            "owner_name": "HostA",
            "mc_state": "stopped",
            "sync_state": "synced",
            "manifest_sha256": "",
        }

        class FakeResp:
            def __init__(self, code: int, body: bytes = b"", headers: dict | None = None):
                self.status_code = code
                self._body = body
                self.content = body
                self.text = body.decode("utf-8", errors="replace")
                self.headers = headers or {}

            def json(self):
                return json.loads(self._body.decode("utf-8"))

            def iter_content(self, chunk_size: int = 65536):
                for i in range(0, len(self._body), chunk_size):
                    yield self._body[i:i + chunk_size]

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def fake_do_request(cfg, method, action, payload=None, timeout=10.0):
            if action == "state":
                return True, 200, {"ok": True, "state": dict(do_state)}
            if action == "mark-stopped":
                do_state["mc_state"] = "stopped"
                return True, 200, {"ok": True, "state": dict(do_state)}
            if action == "mark-synced":
                do_state["epoch"] += 1
                do_state["mc_state"] = "stopped"
                do_state["sync_state"] = "synced"
                do_state["manifest_sha256"] = payload["manifest_sha256"]
                return True, 200, {"ok": True, "state": dict(do_state)}
            return False, 404, {"ok": False}

        def fake_list_blobs(_sas_url, prefix="objects/"):
            out = {}
            for k, v in blobs.items():
                if k.startswith(prefix):
                    out[k] = {"size": len(v), "last_modified": "", "last_modified_ts": mtimes.get(k, 0.0)}
            return out

        def fake_req(method, url, **kwargs):
            p = urlparse(url)
            parts = p.path.strip("/").split("/", 1)
            bname = parts[1] if len(parts) > 1 else ""
            if method == "PUT":
                blobs[bname] = kwargs.get("data") or b""
                clock[0] += 10.0
                mtimes[bname] = clock[0]
                return FakeResp(201)
            if method == "GET":
                if bname not in blobs:
                    return FakeResp(404)
                return FakeResp(200, blobs[bname], {"Content-Length": str(len(blobs[bname]))})
            if method == "DELETE":
                blobs.pop(bname, None)
                mtimes.pop(bname, None)
                return FakeResp(202)
            return FakeResp(400)

        class FakeSession:
            def get(self, u, **kw):
                return fake_req("GET", u, **kw)

            def put(self, u, **kw):
                return fake_req("PUT", u, **kw)

            def delete(self, u, **kw):
                return fake_req("DELETE", u, **kw)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv = root / "smp" / "server"
            _populate_sample_server(srv, level_content=b"WORLD_V1")
            cfg = {
                "enabled": True,
                "cluster_id": "test-gc",
                "node_id": "host-a",
                "node_name": "HostA",
                "smp_root": str(root / "smp"),
                "server_dir": str(srv),
                "backups_dir": str(root / "smp" / "backups"),
                "cluster_secret": generate_cluster_secret(),
                "cloud_coordinator_url": "https://mock.workers.dev",
                "cloud_blob_sas_url": "https://mock.blob.core.windows.net/test?sv=1&sp=rcwl",
            }

            with mock.patch.object(cloud_sync, "_do_request", side_effect=fake_do_request), \
                 mock.patch.object(cloud_sync, "_list_container_blobs", side_effect=fake_list_blobs), \
                 mock.patch.object(cloud_sync, "_http_session", return_value=FakeSession()):
                # Push 3 snapshots: V1 -> V2 -> V3 (only level.dat changes; other 8 files stay shared)
                import hashlib
                self.assertTrue(cloud_sync.push_server_to_cloud(cfg)[0])
                m1 = do_state["manifest_sha256"]
                obj_v1 = hashlib.sha256(b"WORLD_V1").hexdigest()

                (srv / "world" / "level.dat").write_bytes(b"WORLD_V2")
                self.assertTrue(cloud_sync.push_server_to_cloud(cfg)[0])
                m2 = do_state["manifest_sha256"]
                obj_v2 = hashlib.sha256(b"WORLD_V2").hexdigest()

                (srv / "world" / "level.dat").write_bytes(b"WORLD_V3")
                self.assertTrue(cloud_sync.push_server_to_cloud(cfg)[0])
                m3 = do_state["manifest_sha256"]
                obj_v3 = hashlib.sha256(b"WORLD_V3").hexdigest()

                # 1. Fail-closed when running
                do_state["mc_state"] = "running"
                ok_run, msg_run, _ = cloud_sync.cleanup_cloud_storage(cfg, keep_manifests=2, admin_sas_url="https://mock.blob.core.windows.net/test?sp=dl")
                self.assertFalse(ok_run)
                self.assertIn("running", msg_run)
                do_state["mc_state"] = "stopped"

                # 2. Dry-run keeps everything intact
                ok_dry, _, sum_dry = cloud_sync.cleanup_cloud_storage(cfg, keep_manifests=2, dry_run=True)
                self.assertTrue(ok_dry)
                self.assertEqual(sum_dry["deleted_manifests"], 1)
                self.assertEqual(sum_dry["deleted_objects"], 1)
                self.assertIn(f"objects/{obj_v1}", blobs)

                # 3. Real cleanup with keep_manifests=2 deletes m1 & obj_v1 only, keeping m2, m3, obj_v2, obj_v3, and shared files
                ok_gc, msg_gc, sum_gc = cloud_sync.cleanup_cloud_storage(
                    cfg,
                    keep_manifests=2,
                    dry_run=False,
                    admin_sas_url="https://mock.blob.core.windows.net/test?sp=dl",
                )
                self.assertTrue(ok_gc, msg_gc)
                self.assertEqual(sum_gc["deleted_manifests"], 1)
                self.assertEqual(sum_gc["deleted_objects"], 1)
                self.assertNotIn(f"manifests/{m1}.json", blobs)
                self.assertNotIn(f"objects/{obj_v1}", blobs)
                self.assertIn(f"manifests/{m2}.json", blobs)
                self.assertIn(f"manifests/{m3}.json", blobs)
                self.assertIn(f"objects/{obj_v2}", blobs)
                self.assertIn(f"objects/{obj_v3}", blobs)
                self.assertEqual(sum(1 for k in blobs if k.startswith("objects/")), 10)

    def test_multi_host_three_peer_append_invite_and_cloud_auto_discovery(self):
        import mc_cli
        from utils import cloud_sync
        from utils.cluster_state import load_cluster_config

        do_state = {
            "cluster_id": "test-3host",
            "epoch": 1,
            "owner_id": "host-a",
            "owner_name": "HostA",
            "mc_state": "stopped",
            "sync_state": "synced",
            "manifest_sha256": "",
            "peers": {},
        }

        def fake_do(cfg, method, action, payload=None, timeout=10.0):
            if action == "state":
                return True, 200, {"ok": True, "state": dict(do_state)}
            if action == "register-peer":
                nid = payload["node_id"]
                do_state["peers"][nid] = {
                    "name": payload.get("node_name") or nid,
                    "endpoints": list(payload.get("endpoints") or []),
                    "port": int(payload.get("port") or 7842),
                    "os": payload.get("os") or "",
                }
                return True, 200, {"ok": True, "state": dict(do_state)}
            if action == "remove-peer":
                do_state["peers"].pop(payload["node_id"], None)
                return True, 200, {"ok": True, "state": dict(do_state)}
            return False, 404, {"ok": False}

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            st_a = root / "st_a"
            st_b = root / "st_b"
            st_c = root / "st_c"
            srv_a = root / "smp_a" / "server"
            _populate_sample_server(srv_a)

            secret = generate_cluster_secret()
            with mock.patch.object(cloud_sync, "_do_request", side_effect=fake_do), \
                 mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "OK")), \
                 mock.patch.object(mc_cli, "query_peer_status", return_value=(False, "offline", {})), \
                 mock.patch.dict(os.environ, {"MC_PAIR_SKIP_AUTO_IP": "1"}):

                # Host A initializes with Host B (HostB)
                os.environ["MC_CLUSTER_STATE_DIR"] = str(st_a)
                save_cluster_config({
                    "enabled": True,
                    "cluster_id": "test-3host",
                    "node_id": "host-a",
                    "node_name": "HostA",
                    "smp_root": str(root / "smp_a"),
                    "server_dir": str(srv_a),
                    "backups_dir": str(root / "smp_a" / "backups"),
                    "cluster_secret": secret,
                    "cloud_coordinator_url": "https://mock.workers.dev",
                    "cloud_blob_sas_url": "https://mock.blob.core.windows.net/test?sv=1",
                })
                buf1 = io.StringIO()
                with mock.patch("sys.stdout", buf1):
                    self.assertEqual(mc_cli.main([
                        "pair-init",
                        "--my-ip", "100.64.0.1",
                        "--peer-id", "host-b",
                        "--peer-name", "HostB",
                        "--peer-ip", "100.64.0.2",
                    ]), 0)
                tok_b = [ln for ln in buf1.getvalue().splitlines() if "MCHOST-PAIR-v1:" in ln][0].split('"')[1]

                # Host B joins
                os.environ["MC_CLUSTER_STATE_DIR"] = str(st_b)
                with mock.patch.object(mc_cli, "_detect_local_endpoints", return_value=["100.64.0.2:7842"]):
                    self.assertEqual(mc_cli.main(["pair-join", tok_b, "--smp-root", str(root / "smp_b")]), 0)
                cfg_b = load_cluster_config()
                self.assertIn("host-a", cfg_b["peers"])

                # Host A generates universal multi-host --invite (preserving HostB in all_peers!)
                os.environ["MC_CLUSTER_STATE_DIR"] = str(st_a)
                buf2 = io.StringIO()
                with mock.patch("sys.stdout", buf2):
                    self.assertEqual(mc_cli.main(["pair-init", "--my-ip", "100.64.0.1", "--invite"]), 0)
                tok_inv = [ln for ln in buf2.getvalue().splitlines() if "MCHOST-PAIR-v1:" in ln][0].split('"')[1]

                # Host C (HostC) joins with --my-id host-c via universal invite
                os.environ["MC_CLUSTER_STATE_DIR"] = str(st_c)
                with mock.patch.object(mc_cli, "_detect_local_endpoints", return_value=["100.123.131.10:7842"]):
                    self.assertEqual(mc_cli.main([
                        "pair-join", tok_inv,
                        "--my-id", "host-c",
                        "--my-name", "HostC",
                        "--smp-root", str(root / "smp_c"),
                    ]), 0)
                cfg_c = load_cluster_config()
                self.assertIn("host-a", cfg_c["peers"])
                self.assertIn("host-b", cfg_c["peers"])
                self.assertNotIn("host-c", cfg_c["peers"])

                # Host B automatically discovers Host C from Cloudflare DO on status / peers check!
                os.environ["MC_CLUSTER_STATE_DIR"] = str(st_b)
                self.assertEqual(mc_cli.main(["peers"]), 0)
                cfg_b_after = load_cluster_config()
                self.assertIn("host-c", cfg_b_after["peers"])
                self.assertEqual(cfg_b_after["peers"]["host-c"]["endpoints"], ["100.123.131.10:7842"])

                # Explicit peer-add & peer-remove work cleanly
                os.environ["MC_CLUSTER_STATE_DIR"] = str(st_a)
                self.assertEqual(mc_cli.main(["peer-add", "--id", "friend4", "--name", "Friend4", "--ip", "100.1.2.3"]), 0)
                self.assertIn("friend4", load_cluster_config()["peers"])
                self.assertEqual(mc_cli.main(["peer-remove", "friend4"]), 0)
                self.assertNotIn("friend4", load_cluster_config()["peers"])
                os.environ.pop("MC_CLUSTER_STATE_DIR", None)

    def test_portable_linux_cli_wrapper_help_and_status(self):
        import shutil
        bash_bin = None
        if os.name == "nt":
            for cand in (r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files\Git\usr\bin\bash.exe"):
                if Path(cand).is_file():
                    try:
                        if subprocess.run([cand, "-c", "true"], capture_output=True, timeout=5, check=False).returncode == 0:
                            bash_bin = cand
                            break
                    except Exception:
                        pass
        if bash_bin is None:
            cand_w = shutil.which("bash")
            if cand_w:
                try:
                    if subprocess.run([cand_w, "-c", "true"], capture_output=True, timeout=5, check=False).returncode == 0:
                        bash_bin = cand_w
                except Exception:
                    pass
        if not bash_bin:
            self.skipTest("working bash not installed on this platform")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            st = root / "state"
            srv = root / "smp" / "server"
            _populate_sample_server(srv)
            save_cluster_config_env = os.environ.copy()
            save_cluster_config_env["MC_CLUSTER_STATE_DIR"] = str(st)
            save_cluster_config_env["MC_HOST_MANAGER_DIR"] = str(REPO_ROOT)
            save_cluster_config_env["MC_PYTHON_BIN"] = sys.executable

            os.environ["MC_CLUSTER_STATE_DIR"] = str(st)
            try:
                save_cluster_config({
                    "enabled": True,
                    "cluster_id": "test-linux-portable",
                    "node_id": "friend-linux",
                    "node_name": "FriendLinux",
                    "smp_root": str(root / "smp"),
                    "server_dir": str(srv),
                    "backups_dir": str(root / "smp" / "backups"),
                    "allow_console": False,
                    "portable_cli": True,
                })
            finally:
                os.environ.pop("MC_CLUSTER_STATE_DIR", None)

            wrapper = REPO_ROOT / "linux" / "mcserver"
            r_help = subprocess.run([bash_bin, str(wrapper), "help"], env=save_cluster_config_env, capture_output=True, text=True, check=False)
            self.assertEqual(r_help.returncode, 0, r_help.stderr)
            self.assertIn("passmyworld-cli Multi-Host Manager", r_help.stdout)
            self.assertNotIn("mcserver console", r_help.stdout)

            r_stat = subprocess.run([bash_bin, str(wrapper), "status"], env=save_cluster_config_env, capture_output=True, text=True, check=False)
            self.assertEqual(r_stat.returncode, 0, r_stat.stderr)
            self.assertIn(f"PROVIDERS ({platform.system()})", r_stat.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
