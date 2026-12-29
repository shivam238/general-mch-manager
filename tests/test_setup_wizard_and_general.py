import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


class GeneralSetupWizardAndRestoreTests(unittest.TestCase):
    def test_setup_wizard_host_jar_detection_and_friend_join_console_policy(self):
        import mc_cli
        import setup_wizard
        from utils.cluster_state import is_console_allowed, load_cluster_config

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv_a = root / "alex_smp" / "server"
            srv_a.mkdir(parents=True, exist_ok=True)
            (srv_a / "paper-1.21.4.jar").write_bytes(b"FAKEJAR")
            (srv_a / "random-lib.jar").write_bytes(b"OTHERJAR")
            (srv_a / "server.properties").write_text("server-port=25577\n", encoding="utf-8")
            vc_dir = srv_a / "config" / "voicechat"
            vc_dir.mkdir(parents=True, exist_ok=True)
            (vc_dir / "voicechat-server.properties").write_text("port=24499\n", encoding="utf-8")

            st_a = root / "state_a"
            st_b = root / "state_b"

            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st_a), "MC_PAIR_SKIP_AUTO_IP": "1"}), \
                 mock.patch.object(setup_wizard, "collect_tailscale_info", return_value={"connected": False, "ipv4": ""}), \
                 mock.patch.object(setup_wizard, "get_lan_ipv4", return_value="192.168.1.10"):
                buf = io.StringIO()
                with mock.patch("sys.stdout", buf):
                    rc = mc_cli.main([
                        "wizard",
                        "--role", "host",
                        "--cluster", "Alex Survival SMP",
                        "--my-name", "Alex",
                        "--my-id", "alex-linux",
                        "--server-path", str(root / "alex_smp"),
                        "--non-interactive",
                    ])
                    self.assertEqual(rc, 0)

                cfg_a = load_cluster_config()
                self.assertEqual(cfg_a["cluster_id"], "alex-survival-smp")
                self.assertEqual(cfg_a["server_jar"], "paper-1.21.4.jar")
                self.assertEqual(cfg_a["mc_port"], 25577)
                self.assertEqual(cfg_a["voicechat_port"], 24499)
                self.assertTrue(is_console_allowed(cfg_a))

                tok_line = [ln for ln in buf.getvalue().splitlines() if "MCHOST-PAIR-v1:" in ln][0]
                token = tok_line.split('"')[1]

            # Friend joins with token -> console disabled by default!
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st_b), "MC_PAIR_SKIP_AUTO_IP": "1"}), \
                 mock.patch.object(setup_wizard, "collect_tailscale_info", return_value={"connected": False, "ipv4": ""}), \
                 mock.patch.object(setup_wizard, "get_lan_ipv4", return_value="192.168.1.25"):
                rc2 = mc_cli.main([
                    "wizard",
                    "--role", "join",
                    "--token", token,
                    "--my-name", "Maya",
                    "--my-id", "maya-win11",
                    "--server-path", str(root / "maya_smp"),
                    "--non-interactive",
                ])
                self.assertEqual(rc2, 0)
                cfg_b = load_cluster_config()
                self.assertEqual(cfg_b["cluster_id"], "alex-survival-smp")
                self.assertFalse(is_console_allowed(cfg_b))
                self.assertIn("alex-linux", cfg_b["peers"])

    def test_setup_wizard_interactive_flow_and_cli_restore(self):
        import mc_cli
        import setup_wizard
        from utils.cluster_state import load_cluster_config, save_cluster_config

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv = root / "custom_srv"
            srv.mkdir(parents=True, exist_ok=True)
            (srv / "fabric-server-launch.jar").write_bytes(b"FABRICJAR")
            (srv / "extra-lib.jar").write_bytes(b"EXTRAJAR")
            world = srv / "world"
            world.mkdir()
            (world / "level.dat").write_bytes(b"VALID_LEVEL_BEFORE_BACKUP")

            st = root / "state"
            answers = iter([
                "1",                  # Create new cluster
                "Friends Survival",   # SMP name
                "Jordan",             # Display name
                "jordan-pc",          # Node ID
                str(srv),             # Server folder
                "1",                  # Pick JAR #1
                "25565",              # TCP port
                "24454",              # UDP port
                "2G",                 # Min RAM
                "4G",                 # Max RAM
                "N",                  # Do not allow friends console
                "1",                  # P2P Tailscale mode
            ])

            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st)}), \
                 mock.patch.object(setup_wizard, "collect_tailscale_info", return_value={"connected": False, "ipv4": "", "backend_state": "Stopped"}), \
                 mock.patch.object(setup_wizard, "get_lan_ipv4", return_value="10.0.0.5"), \
                 mock.patch("builtins.input", side_effect=lambda _p="": next(answers)):
                rc = mc_cli.main(["setup"])
                self.assertEqual(rc, 0)

                cfg = load_cluster_config()
                self.assertEqual(cfg["cluster_id"], "friends-survival")
                self.assertEqual(cfg["server_jar"], "fabric-server-launch.jar")
                self.assertEqual(cfg["min_ram"], "2G")
                self.assertEqual(cfg["max_ram"], "4G")
                self.assertTrue((srv / "start.sh").is_file() or (srv / "start.bat").is_file())

                # Backup + corrupt + restore via mcserver restore 1
                self.assertEqual(mc_cli.main(["backup"]), 0)
                (world / "level.dat").write_bytes(b"CORRUPTED_DATA")
                self.assertEqual(mc_cli.main(["restore", "1"]), 0)
                self.assertEqual((world / "level.dat").read_bytes(), b"VALID_LEVEL_BEFORE_BACKUP")

                # Re-verify save_cluster_config preserves values
                cfg["enabled"] = False
                save_cluster_config(cfg)

    def test_linux_systemd_playit_service_start_stop(self):
        from utils import providers_win

        pm = providers_win.WindowsProviderManager()
        active_state = {"running": False}

        def fake_run(cmd, **_kwargs):
            r = mock.Mock()
            if cmd[:3] == ["sudo", "-n", "systemctl"]:
                if cmd[3] == "start":
                    active_state["running"] = True
                    r.returncode, r.stdout, r.stderr = 0, "", ""
                elif cmd[3] == "stop":
                    active_state["running"] = False
                    r.returncode, r.stdout, r.stderr = 0, "", ""
            elif cmd[:2] == ["playit", "status"]:
                r.returncode, r.stdout, r.stderr = 0, "tunnel: example-mc.tun.ply.gg\n", ""
            else:
                r.returncode, r.stdout, r.stderr = 0, "", ""
            return r

        with mock.patch.object(providers_win, "has_systemd_playit", return_value=True), \
             mock.patch.object(providers_win, "_systemd_playit_active", side_effect=lambda: active_state["running"]), \
             mock.patch.object(providers_win.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(providers_win.shutil, "which", return_value="/usr/bin/playit"):
            ok, msg = pm.start_playit({"providers": {}})
            self.assertTrue(ok, msg)
            self.assertIn("example-mc.tun.ply.gg", msg)
            self.assertTrue(active_state["running"])

            ok_s, msg_s = pm.stop_playit()
            self.assertTrue(ok_s, msg_s)
            self.assertFalse(active_state["running"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
