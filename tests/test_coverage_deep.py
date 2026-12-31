from __future__ import annotations

import io
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
import zipfile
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
    for k in ("MC_SERVER_PROFILE", "MC_AGENT_PINNED_PROFILE", "MC_SKIP_ENSURE_AGENT"):
        os.environ.pop(k, None)
    return orig


def _make_handler(method: str, path: str, body: bytes = b"", headers: dict | None = None):
    import mc_agent

    h = object.__new__(mc_agent.AgentHandler)
    h.client_address = ("127.0.0.1", 55555)
    h.path = path
    h.command = method
    hdrs = dict(headers or {})
    if body and "Content-Length" not in hdrs:
        hdrs["Content-Length"] = str(len(body))
    h.headers = hdrs
    h.rfile = io.BytesIO(body)
    h.wfile = io.BytesIO()
    h._status = None
    h.send_response = lambda code: setattr(h, "_status", code)
    h.send_header = lambda _k, _v: None
    h.end_headers = lambda: None
    return h


class ClusterApiLocalEndpointsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pmw_deep_api_"))
        self.orig_env = _set_isolated_env(self.tmp)
        self.srv = self.tmp / "srv"
        self.srv.mkdir(parents=True)
        (self.srv / "server.properties").write_text("server-port=25565\n", encoding="utf-8")

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.orig_env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _cfg(self):
        from utils.cluster_state import load_cluster_config, load_ownership, save_cluster_config, save_ownership

        cfg = load_cluster_config()
        cfg.update({
            "enabled": True,
            "cluster_id": "deep-smp",
            "cluster_secret": "a" * 48,
            "node_id": "host-a",
            "node_name": "HostA",
            "server_dir": str(self.srv),
            "backups_dir": str(self.tmp / "backups"),
            "allow_console": True,
        })
        save_cluster_config(cfg)
        own = load_ownership(cfg)
        own["owner_id"] = "host-a"
        own["owner_name"] = "HostA"
        save_ownership(own)
        return cfg

    def test_local_start_pause_stop_providers_console_backup(self):
        from utils.cluster_api import handle_cluster_post, win_providers
        from utils.cluster_state import LOCAL_TOKEN_HEADER, get_or_create_local_token, load_ownership, save_ownership

        cfg = self._cfg()
        tok = get_or_create_local_token()
        base_hdrs = {"Host": "127.0.0.1:7842", LOCAL_TOKEN_HEADER: tok}

        mc_srv = mock.MagicMock()
        mc_srv.get_pid.return_value = 9999
        mc_srv.get_logs.return_value = ["boot failed"]
        mc_srv.is_ready.return_value = True
        mc_srv.get_uptime_seconds.return_value = 12
        mc_srv.send_command.return_value = True

        # 1. /v1/local/operation valid & invalid ttl_s
        h_op_bad = _make_handler("POST", "/v1/local/operation", json.dumps({"state": "syncing", "ttl_s": "bad"}).encode(), headers=base_hdrs)
        handle_cluster_post(h_op_bad, "/v1/local/operation", mc_srv)
        self.assertEqual(h_op_bad._status, 400)

        h_op_ok = _make_handler("POST", "/v1/local/operation", json.dumps({"state": "syncing", "ttl_s": 10}).encode(), headers=base_hdrs)
        handle_cluster_post(h_op_ok, "/v1/local/operation", mc_srv)
        self.assertEqual(h_op_ok._status, 200)

        # 2. /v1/local/start when already running updates providers
        mc_srv.is_running.return_value = True
        with mock.patch("utils.cluster_api.inspect_minecraft_runtime", return_value={"running": True}), \
             mock.patch.object(win_providers, "apply_providers", return_value={"active_providers": ["tailscale"], "addresses": {"tailscale": "100.1.2.3:25565"}}):
            h_ar = _make_handler("POST", "/v1/local/start", json.dumps({"providers": ["tailscale"]}).encode(), headers=base_hdrs)
            handle_cluster_post(h_ar, "/v1/local/start", mc_srv)
            self.assertEqual(h_ar._status, 200)
            self.assertTrue(json.loads(h_ar.wfile.getvalue())["already_running"])

        # 3. /v1/local/start full startup path -> mc_state=running
        mc_srv.is_running.side_effect = None
        mc_srv.is_running.return_value = True
        mc_srv.start.return_value = (True, "started")
        with mock.patch("utils.cluster_api.inspect_minecraft_runtime", side_effect=[{"running": False}, {"running": True, "tcp_port_open": True}]), \
             mock.patch.object(win_providers, "apply_providers", return_value={"active_providers": ["tailscale"], "addresses": {"tailscale": "100.1.2.3:25565"}}):
            h_st = _make_handler("POST", "/v1/local/start", json.dumps({"providers": ["tailscale"], "mode": "crossplay"}).encode(), headers=base_hdrs)
            handle_cluster_post(h_st, "/v1/local/start", mc_srv)
            self.assertEqual(h_st._status, 200)
            self.assertEqual(load_ownership(cfg)["mc_state"], "running")

        # 4. /v1/local/start timeout -> 504
        mc_srv.is_running.side_effect = None
        mc_srv.is_running.return_value = True
        mc_srv.stop.return_value = True
        with mock.patch("utils.cluster_api.inspect_minecraft_runtime", return_value={"running": False, "tcp_port_open": False}), \
             mock.patch("utils.cluster_api.get_startup_timeout_seconds", return_value=0.01), \
             mock.patch("utils.cluster_api.wait_for_minecraft_stopped", return_value=(True, {})), \
             mock.patch.object(win_providers, "stop_all"):
            h_to = _make_handler("POST", "/v1/local/start", json.dumps({"providers": []}).encode(), headers=base_hdrs)
            handle_cluster_post(h_to, "/v1/local/start", mc_srv)
            self.assertEqual(h_to._status, 504)

        # 5. /v1/local/console/send (newline blocked 400, valid sent 200)
        mc_srv.is_running.side_effect = None
        mc_srv.is_running.return_value = True
        h_cbad = _make_handler("POST", "/v1/local/console/send", json.dumps({"cmd": "say hi\nstop"}).encode(), headers=base_hdrs)
        handle_cluster_post(h_cbad, "/v1/local/console/send", mc_srv)
        self.assertEqual(h_cbad._status, 400)

        h_cok = _make_handler("POST", "/v1/local/console/send", json.dumps({"cmd": "list"}).encode(), headers=base_hdrs)
        handle_cluster_post(h_cok, "/v1/local/console/send", mc_srv)
        self.assertEqual(h_cok._status, 200)

        # 6. /v1/local/pause (running -> paused, then already paused -> upgrade to force)
        mc_srv.stop.return_value = True
        with mock.patch("utils.cluster_api.inspect_minecraft_runtime", side_effect=[{"running": True}, {"running": False}]), \
             mock.patch("utils.cluster_api.wait_for_minecraft_stopped", return_value=(True, {})):
            h_p1 = _make_handler("POST", "/v1/local/pause", json.dumps({"force": False}).encode(), headers=base_hdrs)
            handle_cluster_post(h_p1, "/v1/local/pause", mc_srv)
            self.assertEqual(h_p1._status, 200)
            self.assertEqual(load_ownership(cfg)["mc_state"], "paused")

        mc_srv.is_running.return_value = False
        with mock.patch("utils.cluster_api.inspect_minecraft_runtime", return_value={"running": False}):
            h_p2 = _make_handler("POST", "/v1/local/pause", json.dumps({"force": True}).encode(), headers=base_hdrs)
            handle_cluster_post(h_p2, "/v1/local/pause", mc_srv)
            self.assertEqual(h_p2._status, 200)
            self.assertTrue(json.loads(h_p2.wfile.getvalue())["upgraded_to_force"])

        # 7. /v1/local/providers & /v1/local/backup & /v1/local/stop
        with mock.patch.object(win_providers, "apply_providers", return_value={"active_providers": [], "addresses": {}}):
            h_pr = _make_handler("POST", "/v1/local/providers", json.dumps({"providers": []}).encode(), headers=base_hdrs)
            handle_cluster_post(h_pr, "/v1/local/providers", mc_srv)
            self.assertEqual(h_pr._status, 200)

        (self.srv / "world").mkdir(exist_ok=True)
        (self.srv / "world" / "level.dat").write_bytes(b"W1")
        with mock.patch("utils.cluster_api.inspect_minecraft_runtime", return_value={"running": False}):
            h_bk = _make_handler("POST", "/v1/local/backup", json.dumps({"mode": "full"}).encode(), headers=base_hdrs)
            handle_cluster_post(h_bk, "/v1/local/backup", mc_srv)
            self.assertEqual(h_bk._status, 200)
            self.assertTrue(json.loads(h_bk.wfile.getvalue())["name"].endswith(".tar.gz"))

        mc_srv.is_running.return_value = True
        with mock.patch("utils.cluster_api.wait_for_minecraft_stopped", return_value=(True, {})), \
             mock.patch.object(win_providers, "stop_all", return_value={"playit": (True, "stopped")}):
            h_sp = _make_handler("POST", "/v1/local/stop", b"{}", headers=base_hdrs)
            handle_cluster_post(h_sp, "/v1/local/stop", mc_srv)
            self.assertEqual(h_sp._status, 200)
            self.assertEqual(load_ownership(cfg)["mc_state"], "stopped")

        # 8. /v1/local/start ownership changed mid-start -> 409
        own = load_ownership(cfg)
        own["owner_id"] = "host-a"
        save_ownership(own)
        mc_srv.is_running.side_effect = None
        mc_srv.is_running.return_value = True
        def _flip_owner(*_a, **_kw):
            o = load_ownership(cfg)
            o["owner_id"] = "host-b"
            save_ownership(o)
            return True, "started"
        mc_srv.start.side_effect = _flip_owner
        with mock.patch("utils.cluster_api.inspect_minecraft_runtime", side_effect=[{"running": False}, {"running": True, "tcp_port_open": True}]):
            h_race = _make_handler("POST", "/v1/local/start", b"{}", headers=base_hdrs)
            handle_cluster_post(h_race, "/v1/local/start", mc_srv)
            self.assertEqual(h_race._status, 409)


class CliClusterLifecycleAndBackupDeepTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pmw_deep_cli_"))
        self.orig_env = _set_isolated_env(self.tmp)
        self.srv = self.tmp / "srv"
        self.srv.mkdir(parents=True)
        (self.srv / "server.properties").write_text("server-port=25565\n", encoding="utf-8")

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.orig_env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_cmd_pre_start_p2p_handover_cleanup_on_failure_and_stale_session_lock(self):
        import mc_cli
        from utils.cli_cluster import cmd_pre_resume, cmd_pre_start
        from utils.cluster_api import get_active_operation
        from utils.cluster_state import get_cluster_state_dir, load_cluster_config, save_cluster_config

        cfg = load_cluster_config()
        cfg.update({"enabled": True, "node_id": "host-a", "node_name": "HostA", "server_dir": str(self.srv), "backups_dir": str(self.tmp / "backups")})
        save_cluster_config(cfg)

        # 1. Stale session.lock cleared on unclean previous exit
        (self.srv / "world").mkdir()
        lock_file = self.srv / "world" / "session.lock"
        lock_file.write_bytes(b"lock")
        with mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")), \
             mock.patch("utils.cli_cluster._check_peer_active_operations", return_value=(True, "")), \
             mock.patch.object(mc_cli, "inspect_minecraft_runtime", return_value={"running": False, "java_pids": [], "tcp_port_open": False}), \
             mock.patch.object(mc_cli, "evaluate_local_start_safety", return_value={"can_start": True, "unclean_previous_exit": True, "reason": "unclean exit"}):
            rc = cmd_pre_start(cfg)
        self.assertEqual(rc, 0)
        self.assertFalse(lock_file.exists())

        # 2. Failed P2P handover resets active_operation back to 'idle' (regression check)
        with mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")), \
             mock.patch("utils.cli_cluster._check_peer_active_operations", return_value=(True, "")), \
             mock.patch.object(mc_cli, "inspect_minecraft_runtime", return_value={"running": False, "java_pids": [], "tcp_port_open": False}), \
             mock.patch.object(mc_cli, "evaluate_local_start_safety", return_value={"can_start": False, "needs_handover": True, "reason": "owned by B"}), \
             mock.patch.object(mc_cli, "perform_handover_to_me", return_value=(False, "peer offline", {})):
            rc2 = cmd_pre_start(cfg)
        self.assertEqual(rc2, 1)
        self.assertEqual(get_active_operation(get_cluster_state_dir())["state"], "idle")

        # 3. cmd_pre_resume clears stale session.lock on local resume
        lock_file.write_bytes(b"lock2")
        with mock.patch("utils.cli_cluster._check_peer_active_operations", return_value=(True, "")), \
             mock.patch.object(mc_cli, "inspect_minecraft_runtime", return_value={"running": False, "java_pids": [], "tcp_port_open": False}), \
             mock.patch.object(mc_cli, "evaluate_local_start_safety", return_value={"can_start": True}):
            rc_res, info_res = cmd_pre_resume(cfg)
        self.assertEqual(rc_res, 0)
        self.assertFalse(info_res["acquired_cloud"])
        self.assertFalse(lock_file.exists())

    def test_cmd_kick_and_backup_copy_world_safe_rmtree_and_zip_traversal(self):
        from utils import backup_manager
        from utils.cli_pairing import cmd_kick
        from utils.cluster_state import load_cluster_config, save_cluster_config

        cfg = load_cluster_config()
        cfg.update({
            "enabled": True,
            "cluster_id": "k-smp",
            "cluster_secret": "x" * 48,
            "node_id": "host-a",
            "node_name": "HostA",
            "server_dir": str(self.srv),
            "backups_dir": str(self.tmp / "backups"),
            "peers": {
                "bad-peer": {"name": "BadPeer", "endpoints": ["100.64.0.9:7842"]},
                "good-peer": {"name": "GoodPeer", "endpoints": ["100.64.0.2:7842"]},
            },
        })
        save_cluster_config(cfg)

        self.assertEqual(cmd_kick(cfg, ""), 1)
        self.assertEqual(cmd_kick(cfg, "host-a"), 1)
        with mock.patch("utils.cli_pairing._post_to_peers_parallel", return_value=[("good-peer", True, "ok")]):
            rc_k = cmd_kick(cfg, "bad-peer")
        self.assertEqual(rc_k, 0)
        reloaded = load_cluster_config()
        self.assertNotIn("bad-peer", reloaded["peers"])
        self.assertIn("bad-peer", reloaded["revoked_peers"])
        self.assertNotEqual(reloaded["cluster_secret"], "x" * 48)

        # copy_world with progress callback
        (self.srv / "world").mkdir()
        (self.srv / "world" / "level.dat").write_bytes(b"LVL")
        dest_bk = self.tmp / "world_copy"
        progs = []
        backup_manager.copy_world(self.srv, dest_bk, progress_cb=lambda p, m: progs.append((p, m)))
        self.assertTrue((dest_bk / "world" / "level.dat").is_file())
        self.assertTrue(any(p == 100 for p, _ in progs))

        # safe_rmtree removes read-only files cleanly
        ro_dir = self.tmp / "ro_dir"
        ro_dir.mkdir()
        ro_file = ro_dir / "ro.txt"
        ro_file.write_text("hi", encoding="utf-8")
        ro_file.chmod(stat.S_IREAD)
        backup_manager.safe_rmtree(ro_dir)
        self.assertFalse(ro_dir.exists())

        # ZIP traversal & symlink rejection in restore_backup
        bad_zip = self.tmp / "evil.zip"
        with zipfile.ZipFile(bad_zip, "w") as zf:
            zf.writestr("world/../../pwn.txt", "evil")
        self.assertFalse(backup_manager.restore_backup(bad_zip, self.srv))
        self.assertFalse((self.tmp / "pwn.txt").exists())


if __name__ == "__main__":
    unittest.main()
