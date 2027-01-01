from __future__ import annotations

import os
import shutil
import sys
import tempfile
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
    for k in ("MC_SERVER_PROFILE", "MC_AGENT_PINNED_PROFILE", "MC_SKIP_ENSURE_AGENT"):
        os.environ.pop(k, None)
    return orig


class McCliDispatchAndMovedFolderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pmw_cov_cli_"))
        self.orig_env = _set_isolated_env(self.tmp)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.orig_env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_extract_server_override_and_corrupt_help(self):
        import mc_cli
        from utils.cluster_state import CorruptStateError

        prof, cleaned, err = mc_cli._extract_server_override(["--server", "alpha", "status"])
        self.assertEqual((prof, cleaned, err), ("alpha", ["status"], ""))

        prof2, cleaned2, err2 = mc_cli._extract_server_override(["--server=beta", "on"])
        self.assertEqual((prof2, cleaned2, err2), ("beta", ["on"], ""))

        self.assertIn("Missing profile name", mc_cli._extract_server_override(["--server"])[2])
        self.assertIn("Missing profile name", mc_cli._extract_server_override(["--server="])[2])

        with mock.patch("mc_cli.load_cluster_config", side_effect=CorruptStateError("bad json")), \
             mock.patch("mc_cli.print_win_help") as m_help:
            self.assertEqual(mc_cli._dispatch_main(["--help"]), 0)
            m_help.assert_called_once_with(None)

        self.assertEqual(mc_cli.main(["--server"]), 2)
        self.assertEqual(mc_cli.main(["definitely-unknown-cmd"]), 1)

    def test_ensure_local_agent_conflict_port_bump_and_moved_dir_recovery(self):
        import mc_cli
        from utils.cluster_state import get_cluster_state_dir, load_cluster_config, save_cluster_config

        srv = self.tmp / "smp" / "server"
        srv.mkdir(parents=True)
        (srv / "server.properties").write_text("server-port=25565\n", encoding="utf-8")
        cfg = load_cluster_config()
        cfg["server_dir"] = str(srv)
        cfg["backups_dir"] = str(self.tmp / "smp" / "backups")
        cfg["agent_port"] = 7842
        save_cluster_config(cfg)

        # Agent alive check rejects wrong state_dir and ensure_local_agent bumps port
        other_dir = str(self.tmp / "other_profile")
        ping_seq = [
            (True, {"state_dir": other_dir}),   # initial _agent_alive -> False (wrong dir)
            (True, {"state_dir": other_dir}),   # port conflict check -> bumps port
            (True, {"state_dir": str(get_cluster_state_dir().resolve())}),  # post-Popen _agent_alive -> True
        ]
        with mock.patch("mc_cli._ping_agent", side_effect=ping_seq), \
             mock.patch("mc_cli.allocate_next_agent_port", return_value=7855), \
             mock.patch("mc_cli.subprocess.Popen") as m_popen:
            ok, msg = mc_cli.ensure_local_agent(cfg)
        self.assertTrue(ok, msg)
        self.assertEqual(cfg["agent_port"], 7855)
        m_popen.assert_called_once()

        # _maybe_resolve_moved_server_dir creates marker when dir exists
        cfg2 = mc_cli._maybe_resolve_moved_server_dir(cfg)
        self.assertTrue((srv / ".pmw-server.json").is_file())
        self.assertEqual(cfg2["server_dir"], str(srv))

        # Rename folder, simulate TTY confirmation 'y' + agent restart
        moved_srv = self.tmp / "smp-moved" / "server"
        shutil.move(str(self.tmp / "smp"), str(self.tmp / "smp-moved"))
        with mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch("mc_cli.find_moved_server_dir", return_value=moved_srv), \
             mock.patch("builtins.input", return_value="y"), \
             mock.patch("mc_cli._agent_alive", return_value=True), \
             mock.patch("mc_cli._local_post", return_value=(200, {"ok": True})) as m_post, \
             mock.patch("mc_cli.ensure_local_agent", return_value=(True, "ok")), \
             mock.patch("mc_cli.time.sleep", lambda _s: None):
            updated = mc_cli._maybe_resolve_moved_server_dir(cfg2)
        self.assertEqual(Path(updated["server_dir"]).resolve(), moved_srv.resolve())
        m_post.assert_called_once()

        # KeyboardInterrupt on prompt keeps original cfg safely
        updated["server_dir"] = str(self.tmp / "missing_now")
        with mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch("mc_cli.find_moved_server_dir", return_value=moved_srv), \
             mock.patch("builtins.input", side_effect=KeyboardInterrupt):
            kept = mc_cli._maybe_resolve_moved_server_dir(updated)
        self.assertEqual(kept["server_dir"], str(self.tmp / "missing_now"))


class LifecyclePauseResumeMenuCoverageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pmw_cov_lc_"))
        self.orig_env = _set_isolated_env(self.tmp)
        self.srv = self.tmp / "srv"
        self.srv.mkdir(parents=True)
        (self.srv / "server.properties").write_text("server-port=25565\n", encoding="utf-8")

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.orig_env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _cfg(self):
        from utils.cluster_state import load_cluster_config, save_cluster_config
        cfg = load_cluster_config()
        cfg["server_dir"] = str(self.srv)
        cfg["backups_dir"] = str(self.tmp / "backups")
        cfg["node_id"] = "node-test"
        cfg["node_name"] = "NodeTest"
        save_cluster_config(cfg)
        return cfg

    def test_cmd_win_pause_and_resume_all_paths(self):
        import mc_cli
        from utils.cli_lifecycle import cmd_win_pause, cmd_win_resume
        from utils.cluster_state import load_ownership, save_ownership

        cfg = self._cfg()
        self.assertEqual(cmd_win_pause(cfg, ["--invalid"]), 2)
        self.assertEqual(cmd_win_resume(cfg, ["extra"]), 2)

        # Offline paused session can upgrade to --force
        own = load_ownership(cfg)
        own["mc_state"] = "paused"
        own["paused_force"] = False
        save_ownership(own)
        with mock.patch.object(mc_cli, "_agent_alive", return_value=False), \
             mock.patch.object(mc_cli, "inspect_minecraft_runtime", return_value={"running": False}):
            self.assertEqual(cmd_win_pause(cfg, ["--force"]), 0)
            self.assertTrue(load_ownership(cfg)["paused_force"])
            self.assertEqual(cmd_win_pause(cfg, []), 0)  # already paused message

        # Live agent pause (normal + already_paused + live TUI branch)
        own["mc_state"] = "running"
        save_ownership(own)
        with mock.patch.object(mc_cli, "_agent_alive", return_value=True), \
             mock.patch.object(mc_cli, "_local_get", return_value=(200, {"ok": True, "runtime": {"running": True}, "managed_running": True, "ownership": own})), \
             mock.patch.object(mc_cli, "_local_post", return_value=(200, {"ok": True, "ownership": {"active_providers": ["tailscale"]}, "remaining_seconds": 900})), \
             mock.patch.object(mc_cli, "ui_is_live", return_value=False):
            self.assertEqual(cmd_win_pause(cfg, []), 0)

        # Live pause when UI is live and already paused upgrading to force
        own["mc_state"] = "paused"
        save_ownership(own)
        with mock.patch.object(mc_cli, "_agent_alive", return_value=True), \
             mock.patch.object(mc_cli, "_local_get", return_value=(200, {"ok": True, "runtime": {"running": False}, "managed_running": False, "ownership": own})), \
             mock.patch.object(mc_cli, "_local_post", return_value=(200, {"ok": True, "already_paused": True, "upgraded_to_force": True, "ownership": {"active_providers": ["playit"], "paused_force": True}, "remaining_seconds": None})), \
             mock.patch.object(mc_cli, "ui_is_live", return_value=True):
            self.assertEqual(cmd_win_pause(cfg, ["--force"]), 0)

        # Resume when pause expired due to 15-min timeout -> clear message
        own["mc_state"] = "stopped"
        own["last_pause_expired_at"] = "2026-12-31T00:00:00Z"
        save_ownership(own)
        with mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")), \
             mock.patch.object(mc_cli, "_local_get", return_value=(200, {"ok": True, "runtime": {"running": False}, "managed_running": False, "ownership": own})):
            self.assertEqual(cmd_win_resume(cfg, []), 1)

        # Resume failure after Cloud lock acquire rolls back Cloud lock & preserves paused state
        own["mc_state"] = "paused"
        own["paused_providers"] = []
        own.pop("last_pause_expired_at", None)
        save_ownership(own)
        with mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")), \
             mock.patch.object(mc_cli, "_local_get", return_value=(200, {"ok": True, "runtime": {"running": False}, "managed_running": False, "ownership": own})), \
             mock.patch.object(mc_cli, "cmd_pre_resume", return_value=(0, {"acquired_cloud": True})), \
             mock.patch("utils.cli_lifecycle._execute_local_start", return_value=(False, {})), \
             mock.patch("utils.cli_lifecycle._rollback_failed_cloud_start") as m_rb, \
             mock.patch.object(mc_cli, "release_cloud_reservation") as m_rel:
            self.assertEqual(cmd_win_resume(cfg, []), 1)
            m_rb.assert_called_once()
            m_rel.assert_called_once()

    def test_cmd_menu_tools_advanced_and_profile_switching(self):
        import mc_cli
        from utils.cli_lifecycle import MENU_EXIT_SHELL, cmd_menu, _menu_pick_profile, _menu_run_advanced, _menu_run_tools
        from utils.cluster_state import load_cluster_config, save_cluster_config, set_active_profile_name

        os.environ.pop("MC_CLUSTER_STATE_DIR", None)
        cfg = self._cfg()
        srv2 = self.tmp / "srv2"
        srv2.mkdir(parents=True)
        (srv2 / "server.properties").write_text("server-port=25566\n", encoding="utf-8")
        set_active_profile_name("beta")
        cfg2 = load_cluster_config()
        cfg2.update({"profile_name": "beta", "cluster_id": "beta-smp", "server_dir": str(srv2), "backups_dir": str(self.tmp / "bk2"), "mc_port": 25566, "agent_port": 7843})
        save_cluster_config(cfg2)
        set_active_profile_name("default")

        # Non-live UI refuses menu
        with mock.patch.object(mc_cli, "ui_is_live", return_value=False):
            self.assertEqual(cmd_menu(cfg), 1)

        # Test profile picker
        with mock.patch.object(mc_cli, "prompt_menu_tui", side_effect=["beta", "__back__"]), \
             mock.patch.object(mc_cli, "cmd_use", return_value=0) as m_use:
            self.assertTrue(_menu_pick_profile(cfg))
            m_use.assert_called_once_with(["beta"])
            self.assertFalse(_menu_pick_profile(cfg))

        # Test Advanced menu navigation (agent status, invite, rotate, leave cancelled, back)
        cfg["peers"] = {"p1": {"name": "Peer1", "tailscale_ip": "100.1.1.2"}}
        with mock.patch.object(mc_cli, "load_cluster_config", return_value=cfg), \
             mock.patch.object(mc_cli, "prompt_menu_tui", side_effect=["agent", "status", "invite", "universal", "kick_peer", "p1", "remove", "rotate_secret", "__back__"]), \
             mock.patch.object(mc_cli, "main", return_value=0) as m_main, \
             mock.patch("utils.cli_lifecycle._pause_before_menu"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value="y"):
            _menu_run_advanced(cfg)
        ran_cmds = [call[0][0] for call in m_main.call_args_list]
        self.assertIn(["agent", "status"], ran_cmds)
        self.assertIn(["pair-init", "--invite", "--append"], ran_cmds)
        self.assertIn(["peer-remove", "p1"], ran_cmds)
        self.assertIn(["rotate-secret"], ran_cmds)

        # Test Tools menu -> update reloaded & uninstall
        with mock.patch.object(mc_cli, "load_cluster_config", return_value=cfg), \
             mock.patch.object(mc_cli, "prompt_menu_tui", side_effect=["peers", "update"]), \
             mock.patch.object(mc_cli, "cmd_peers"), \
             mock.patch.object(mc_cli, "cmd_self_update", return_value=0), \
             mock.patch("utils.cli_lifecycle._pause_before_menu"):
            self.assertEqual(_menu_run_tools(cfg), "reloaded")

        with mock.patch.object(mc_cli, "load_cluster_config", return_value=cfg), \
             mock.patch.object(mc_cli, "prompt_menu_tui", side_effect=["uninstall"]), \
             mock.patch.object(mc_cli, "cmd_self_uninstall", return_value=0):
            self.assertEqual(_menu_run_tools(cfg), "uninstalled")

        # Main menu: backup -> full, then shell exit
        with mock.patch.object(mc_cli, "ui_is_live", return_value=True), \
             mock.patch("utils.cli_lifecycle._menu_snapshot", return_value=(cfg, {"mc_state": "stopped"}, {"running": False})), \
             mock.patch.object(mc_cli, "prompt_menu_tui", side_effect=["backup", "full", "shell"]), \
             mock.patch.object(mc_cli, "cmd_win_backup", return_value=0) as m_bk, \
             mock.patch("utils.cli_lifecycle._pause_before_menu"):
            rc_menu = cmd_menu(cfg)
        self.assertEqual(rc_menu, MENU_EXIT_SHELL)
        m_bk.assert_called_once()


class StatusClusterAndTuiCoverageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pmw_cov_st_"))
        self.orig_env = _set_isolated_env(self.tmp)
        self.srv = self.tmp / "srv"
        self.srv.mkdir(parents=True)
        (self.srv / "server.properties").write_text("server-port=25565\n", encoding="utf-8")

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.orig_env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_status_brief_servers_use_and_cluster_hooks(self):
        from utils.cli_status import _get_playit_live_status, cmd_servers, cmd_status, cmd_use
        from utils.cli_cluster import cmd_post_start, cmd_post_stop, cmd_sync_push
        from utils.cluster_state import load_cluster_config, save_cluster_config, set_active_profile_name

        os.environ.pop("MC_CLUSTER_STATE_DIR", None)
        cfg = load_cluster_config()
        cfg["server_dir"] = str(self.srv)
        cfg["backups_dir"] = str(self.tmp / "backups")
        save_cluster_config(cfg)
        set_active_profile_name("second")
        cfg2 = load_cluster_config()
        cfg2.update({"profile_name": "second", "cluster_id": "sec-smp", "server_dir": str(self.srv), "backups_dir": str(self.tmp / "bk2"), "mc_port": 25567, "agent_port": 7844})
        save_cluster_config(cfg2)
        set_active_profile_name("default")

        self.assertEqual(cmd_use(["nonexistent-prof"]), 1)
        self.assertEqual(cmd_use(["second"]), 0)
        with mock.patch("mc_cli._ping_agent", return_value=(False, {})):
            self.assertEqual(cmd_servers(), 0)
            self.assertEqual(cmd_status(cfg, brief=True, watch=False), 0)
        self.assertEqual(_get_playit_live_status(cfg)[0], False)

        # cmd_post_start updates stopped ownership cleanly
        cfg["enabled"] = True
        self.assertEqual(cmd_post_start(cfg, "tailscale", '{"local":"localhost:25565"}'), 0)
        self.assertEqual(cmd_post_stop(cfg), 0)
        # sync-push without cloud configured fails gracefully
        self.assertEqual(cmd_sync_push(cfg, []), 1)

    def test_tui_log_stages_progress_box_and_resolve_host(self):
        from utils.tui import detect_mc_log_stage, resolve_active_host_info, run_with_progress_box

        logs_dir = self.srv / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        latest = logs_dir / "latest.log"
        for msg, expected in [
            ("Loading libraries...", "Loading mods & plugins..."),
            ("Preparing start region for minecraft:overworld", "Loading world chunks..."),
            ("Voice chat server started at port 24454", "Voice Chat ready..."),
            ("Done (2.41s)! For help", "Server ready, verifying port..."),
        ]:
            latest.write_text(msg + "\n", encoding="utf-8")
            self.assertEqual(detect_mc_log_stage(self.srv, 5.0), expected)
        latest.unlink()
        self.assertEqual(detect_mc_log_stage(self.srv, 30.0), "Starting Minecraft (slow)...")

        # Live TTY progress box renders & returns value, and propagates errors
        with mock.patch("utils.tui.ui_is_live", return_value=True), \
             mock.patch("utils.tui._hidden_cursor"), \
             mock.patch("utils.tui._terminal_cbreak"), \
             mock.patch("utils.tui._redraw_lines", return_value=4), \
             mock.patch("utils.tui._clear_drawn_lines"):
            val, _el = run_with_progress_box("TEST", lambda cb: (cb(50, "half"), "ok")[1], poll_interval=0.01)
            self.assertEqual(val, "ok")
            with self.assertRaises(RuntimeError):
                run_with_progress_box("ERR", lambda _cb: (_ for _ in ()).throw(RuntimeError("boom")), poll_interval=0.01)

        # resolve_active_host_info when peer is active host
        cfg = {"mc_port": 25565, "voicechat_port": 24454, "peers": {"p1": {"name": "Alice", "tailscale_ip": "100.2.3.4"}}}
        info = resolve_active_host_info(
            cfg,
            {"mc_state": "stopped"},
            {"running": False},
            None,
            None,
            [("p1", True, "ok", {"runtime": {"running": True, "udp_voicechat_open": True}, "ownership": {"active_providers": ["tailscale"], "joining_addresses": {}}})],
        )
        self.assertFalse(info["is_self"])
        self.assertEqual(info["addresses"]["tailscale"], "100.2.3.4:25565")
        self.assertEqual(info["addresses"]["voicechat_tailscale"], "100.2.3.4:24454 (UDP)")

    def test_pause_before_menu_clears_screen_when_live(self):
        import io
        import mc_cli
        from utils.cli_lifecycle import _pause_before_menu

        buf = io.StringIO()
        with mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(mc_cli, "ui_is_live", return_value=True), \
             mock.patch("builtins.input", return_value=""), \
             mock.patch.object(sys, "stdout", buf):
            _pause_before_menu()
        self.assertEqual(buf.getvalue(), "\x1b[2J\x1b[H")

        buf_plain = io.StringIO()
        with mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(mc_cli, "ui_is_live", return_value=False), \
             mock.patch("builtins.input", return_value=""), \
             mock.patch.object(sys, "stdout", buf_plain):
            _pause_before_menu()
        self.assertEqual(buf_plain.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
