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
                 mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "mock")), \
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
                 mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "mock")), \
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
                "26565",              # TCP port (isolated from live 25565)
                "26564",              # UDP port
                "2G",                 # Min RAM
                "4G",                 # Max RAM
                "N",                  # Do not allow friends console
                "1",                  # P2P Tailscale mode
            ])

            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st)}), \
                 mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "mock")), \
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

        with tempfile.TemporaryDirectory() as tmp_state, \
             mock.patch.dict(os.environ, {"MC_BASE_STATE_DIR": tmp_state}), \
             mock.patch.object(providers_win, "has_systemd_playit", return_value=True), \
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

    def test_kick_revokes_peer_rotates_secret_and_leave_removes_self(self):
        import json
        import re
        import socket
        import subprocess
        import time
        import urllib.request

        repo = Path(__file__).resolve().parent.parent
        cli = str(repo / "mc_cli.py")
        agent_py = str(repo / "mc_agent.py")

        def free_port() -> int:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                return s.getsockname()[1]

        def wait_agent(port: int, timeout_s: float = 12.0) -> None:
            deadline = time.monotonic() + timeout_s
            while time.monotonic() < deadline:
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/cluster/ping", timeout=0.5) as resp:
                        if resp.status == 200:
                            return
                except Exception:
                    pass
                time.sleep(0.1)
            self.fail(f"Test agent failed to become ready on port {port}")

        def run_cli(st: Path, args: list[str]):
            env = os.environ.copy()
            env["MC_CLUSTER_STATE_DIR"] = str(st)
            env["PYTHONPATH"] = str(repo)
            env["MCSERVER_SKIP_BACKUP_PROMPT"] = "1"
            env["MC_SKIP_ENSURE_AGENT"] = "1"
            return subprocess.run([sys.executable, cli, *args], env=env, capture_output=True, text=True, check=False)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            st_a, st_b, st_c = root / "st_a", root / "st_b", root / "st_c"
            srv_a = root / "srv_a"
            srv_a.mkdir(parents=True)
            (srv_a / "server.jar").write_bytes(b"JAR")
            (srv_a / "world").mkdir()
            (srv_a / "world" / "level.dat").write_bytes(b"WORLD")

            p_a, p_b, p_c, mc_p = free_port(), free_port(), free_port(), free_port()

            st_a.mkdir(parents=True, exist_ok=True)
            (st_a / "cluster_config.json").write_text(json.dumps({"agent_port": p_a}), encoding="utf-8")
            ea = os.environ.copy(); ea["MC_CLUSTER_STATE_DIR"] = str(st_a); ea["PYTHONPATH"] = str(repo)
            ag_a = subprocess.Popen([sys.executable, agent_py], env=ea, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            ag_b = ag_c = None
            try:
                wait_agent(p_a)
                self.assertEqual(run_cli(st_a, [
                    "wizard", "--role", "host", "--cluster", "KickTest",
                    "--my-name", "Admin", "--my-id", "admin-pc",
                    "--server-path", str(srv_a), "--mc-port", str(mc_p), "--non-interactive",
                ]).returncode, 0)
                tok1 = re.search(r'"(MCHOST-PAIR-v1:[^"]+)"', run_cli(st_a, ["pair-init", "--my-ip", "127.0.0.1", "--port", str(p_a), "--invite"]).stdout).group(1)
                st_b.mkdir(parents=True, exist_ok=True)
                (st_b / "cluster_config.json").write_text(json.dumps({"agent_port": p_b}), encoding="utf-8")
                eb = os.environ.copy(); eb["MC_CLUSTER_STATE_DIR"] = str(st_b); eb["PYTHONPATH"] = str(repo)
                ag_b = subprocess.Popen([sys.executable, agent_py], env=eb, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                wait_agent(p_b)
                self.assertEqual(run_cli(st_b, ["wizard", "--role", "join", "--token", tok1, "--my-name", "Trusted", "--my-id", "trusted-pc", "--server-path", str(root / "srv_b"), "--non-interactive"]).returncode, 0)
                self.assertEqual(run_cli(st_a, ["peer-add", "--id", "trusted-pc", "--name", "Trusted", "--ip", f"127.0.0.1:{p_b}"]).returncode, 0)

                tok2 = re.search(r'"(MCHOST-PAIR-v1:[^"]+)"', run_cli(st_a, ["pair-init", "--my-ip", "127.0.0.1", "--port", str(p_a), "--invite"]).stdout).group(1)
                st_c.mkdir(parents=True, exist_ok=True)
                (st_c / "cluster_config.json").write_text(json.dumps({"agent_port": p_c}), encoding="utf-8")
                ec = os.environ.copy(); ec["MC_CLUSTER_STATE_DIR"] = str(st_c); ec["PYTHONPATH"] = str(repo)
                ag_c = subprocess.Popen([sys.executable, agent_py], env=ec, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                wait_agent(p_c)
                self.assertEqual(run_cli(st_c, ["wizard", "--role", "join", "--token", tok2, "--my-name", "BadUser", "--my-id", "bad-pc", "--server-path", str(root / "srv_c"), "--non-interactive"]).returncode, 0)
                self.assertEqual(run_cli(st_a, ["peer-add", "--id", "bad-pc", "--name", "BadUser", "--ip", f"127.0.0.1:{p_c}"]).returncode, 0)
                self.assertEqual(run_cli(st_b, ["peer-add", "--id", "bad-pc", "--name", "BadUser", "--ip", f"127.0.0.1:{p_c}"]).returncode, 0)

                old_secret = json.loads((st_a / "cluster_config.json").read_text())["cluster_secret"]

                # 1. Admin kicks bad-pc -> secret rotates on Admin AND TrustedFriend!
                r_kick = run_cli(st_a, ["kick", "bad-pc"])
                self.assertEqual(r_kick.returncode, 0, r_kick.stderr + r_kick.stdout)
                c_a_new = json.loads((st_a / "cluster_config.json").read_text())
                c_b_new = json.loads((st_b / "cluster_config.json").read_text())
                self.assertNotEqual(c_a_new["cluster_secret"], old_secret)
                self.assertEqual(
                    c_a_new["cluster_secret"],
                    c_b_new["cluster_secret"],
                    f"kick output:\n{r_kick.stdout}\n{r_kick.stderr}",
                )
                self.assertNotIn("bad-pc", c_a_new["peers"])
                self.assertNotIn("bad-pc", c_b_new["peers"])

                # 2. BadUser is rejected (401/403) when trying to query OR handover from Admin or TrustedFriend!
                from utils.cluster_state import query_peer_status
                ok_ab, msg_ab, _ = query_peer_status(json.loads((st_c / "cluster_config.json").read_text()), "admin-pc", timeout=3.0)
                ok_cb, msg_cb, _ = query_peer_status(json.loads((st_c / "cluster_config.json").read_text()), "trusted-pc", timeout=3.0)
                self.assertFalse(ok_ab)
                self.assertFalse(ok_cb)
                self.assertIn("401", msg_ab)
                self.assertIn("401", msg_cb)

                # 3. Admin and TrustedFriend STILL authenticate cleanly with each other!
                r_stat_b = run_cli(st_b, ["status"])
                self.assertEqual(r_stat_b.returncode, 0)
                self.assertIn("admin-pc: ONLINE", r_stat_b.stdout)

                # 4. TrustedFriend leaves cleanly via `mcserver leave`
                r_leave = run_cli(st_b, ["leave"])
                self.assertEqual(r_leave.returncode, 0, r_leave.stderr + r_leave.stdout)
                c_b_left = json.loads((st_b / "cluster_config.json").read_text())
                c_a_after_leave = json.loads((st_a / "cluster_config.json").read_text())
                self.assertFalse(c_b_left["enabled"])
                self.assertEqual(c_b_left["cluster_secret"], "")
                self.assertEqual(c_a_after_leave["peers"], {})
            finally:
                for p in (ag_a, ag_b, ag_c):
                    if p is not None and p.poll() is None:
                        p.terminate()
                        p.wait(timeout=4)
                    if p is not None and p.stdout is not None:
                        p.stdout.close()

    def test_automation_configs_and_clock_skew_hint(self):
        from utils import cloud_sync

        repo = Path(__file__).resolve().parent.parent
        reqs = (repo / "requirements.txt").read_text(encoding="utf-8").lower()
        self.assertIn("requests", reqs)
        self.assertIn("psutil", reqs)

        ps1 = (repo / "windows" / "install-windows.ps1").read_text(encoding="utf-8")
        self.assertIn("Tailscale.Tailscale", ps1)
        self.assertNotIn("Tailscale.tailscale", ps1)
        self.assertIn("playit-windows-x86_64-signed.exe", ps1)
        self.assertIn("UTF8Encoding($false)", ps1)
        self.assertIn("Name LIKE 'python%'", ps1)
        self.assertIn("w32tm /resync", ps1)
        self.assertIn("--my-id $NodeId --my-name $NodeName", ps1)

        uninst = (repo / "windows" / "uninstall-mch-manager.bat").read_text(encoding="utf-8")
        self.assertIn("-Encoding UTF8", uninst)
        self.assertIn("Uninstall ^& Cleanup", uninst)
        self.assertNotIn("'agy*'", uninst)
        self.assertNotIn("'antigravity*'", uninst)

        sh = (repo / "linux" / "install-linux.sh").read_text(encoding="utf-8")
        self.assertIn("playit-linux-", sh)
        self.assertIn("psutil", sh)

        fake_resp = mock.Mock()
        fake_resp.status_code = 401
        fake_resp.json.return_value = {"ok": False, "msg": "Cluster request timestamp outside allowed window"}
        with mock.patch.object(cloud_sync.requests, "request", return_value=fake_resp):
            ok, code, data = cloud_sync._do_request(
                {
                    "cloud_coordinator_url": "https://example.workers.dev",
                    "cluster_secret": "a" * 64,
                    "cluster_id": "test-smp",
                    "node_id": "node-1",
                },
                "GET",
                "state",
            )
        self.assertFalse(ok)
        self.assertEqual(code, 401)
        self.assertIn("w32tm /resync", data["msg"])

    def test_tui_box_rendering_menus_and_live_spinner(self):
        import io
        import time
        from utils import tui

        lines = tui.box_lines("MC SERVER • TEST", [tui.format_status_row("ok", "Minecraft", "Ready", "1.2s"), tui.format_status_row("skip", "Playit.gg", "Not selected")], width=68)
        vis_widths = {tui._visible_len(ln) for ln in lines}
        self.assertEqual(len(vis_widths), 1)
        self.assertTrue(any("MC SERVER • TEST" in ln for ln in lines))

        # Fixed-width rows ensure duration column never jumps horizontally
        r1 = tui.format_status_row("spin", "Minecraft Server", "Starting...", "1.2s", tick=0)
        r2 = tui.format_status_row("spin", "Minecraft Server", "Loading world chunks...", "12.4s", tick=3)
        self.assertEqual(tui._visible_len(r1), tui._visible_len(r2))
        self.assertIn("50%", tui._ANSI_RE.sub("", tui.render_progress_bar(50)))
        self.assertEqual(len(tui._ANSI_RE.sub("", tui.render_pulse_bar(4, width=20, seg_len=5))), 20)

        p_res, p_el = tui.run_with_progress_box(
            "TEST PROGRESS",
            lambda cb: (cb(50, "Halfway"), cb(100, "Done"), "ok_p")[2],
        )
        self.assertEqual(p_res, "ok_p")
        self.assertGreaterEqual(p_el, 0.0)

        with mock.patch.object(tui, "read_key", side_effect=lambda: "ENTER"), \
             mock.patch.object(tui, "ui_is_live", return_value=False), \
             mock.patch("sys.stdout", new_callable=io.StringIO):
            self.assertEqual(tui.prompt_providers_tui(), ["tailscale"])

        keys = iter(["UP", "SPACE", "ENTER"])  # default tailscale (cursor=1) -> up to playit -> toggle on -> playit+tailscale
        with mock.patch.object(tui, "read_key", side_effect=lambda: next(keys)), \
             mock.patch.object(tui, "ui_is_live", return_value=False), \
             mock.patch("sys.stdout", new_callable=io.StringIO):
            picked = tui.prompt_providers_tui()
            self.assertEqual(picked, ["playit", "tailscale"])

        cancel_keys = iter(["A", "N", "ESC"])
        with mock.patch.object(tui, "read_key", side_effect=lambda: next(cancel_keys)), \
             mock.patch.object(tui, "ui_is_live", return_value=False), \
             mock.patch("sys.stdout", new_callable=io.StringIO):
            self.assertIsNone(tui.prompt_providers_tui())

        mode_keys = iter(["DOWN", "ENTER"])
        with mock.patch.object(tui, "read_key", side_effect=lambda: next(mode_keys)), \
             mock.patch.object(tui, "ui_is_live", return_value=False), \
             mock.patch("sys.stdout", new_callable=io.StringIO):
            self.assertEqual(tui.prompt_mode_tui(), "crossplay")

        with mock.patch.object(tui, "ui_is_live", return_value=False), \
             mock.patch("sys.stdout", new_callable=io.StringIO) as buf:
            res, el = tui.run_with_live_box(
                "TEST SPIN",
                lambda: (time.sleep(0.06), "done_val")[1],
                lambda e, t: [tui.format_status_row("spin", "Work", f"step {t}", tick=t)],
                poll_interval=0.01,
            )
            self.assertEqual(res, "done_val")
            self.assertGreaterEqual(el, 0.0)
            self.assertIn("TEST SPIN", buf.getvalue())

    def test_delta_pre_sync_backup_and_restore_and_progress(self):
        import tarfile
        from utils import backup_manager
        from utils.sync_manifest import (
            apply_staged_sync,
            build_manifest,
            compute_sync_plan,
            staging_dir_for,
            write_staged_file_from_stream,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            remote_srv = root / "remote"
            local_srv = root / "local"
            bkp_dir = root / "backups"

            # Local starts with untouched mod, OLD level.dat, and old_region.mca (to be deleted by remote)
            (local_srv / "mods").mkdir(parents=True, exist_ok=True)
            (local_srv / "mods" / "untouched.jar").write_bytes(b"UNCHANGED_MOD_DATA")
            (local_srv / "world").mkdir(parents=True, exist_ok=True)
            (local_srv / "world" / "level.dat").write_bytes(b"OLD_LEVEL_BYTES")
            (local_srv / "world" / "old_region.mca").write_bytes(b"OLD_REGION_BYTES")

            # Remote has untouched mod, NEW level.dat, NO old_region.mca, and brand new playerdata file
            (remote_srv / "mods").mkdir(parents=True, exist_ok=True)
            (remote_srv / "mods" / "untouched.jar").write_bytes(b"UNCHANGED_MOD_DATA")
            (remote_srv / "world" / "playerdata").mkdir(parents=True, exist_ok=True)
            (remote_srv / "world" / "level.dat").write_bytes(b"NEW_LEVEL_BYTES_V2")
            (remote_srv / "world" / "playerdata" / "new_player.dat").write_bytes(b"NEW_PLAYER_DATA")

            manifest = build_manifest(remote_srv)
            plan = compute_sync_plan(manifest, local_srv)
            self.assertEqual(len(plan["to_download"]), 2)
            self.assertEqual(plan["to_delete"], ["world/old_region.mca"])

            delta_events = []
            delta_arc = backup_manager.create_delta_pre_sync_backup(
                local_srv,
                bkp_dir,
                plan,
                transfer_id="tid-delta-1",
                keep=5,
                progress_cb=lambda p, m: delta_events.append((p, m)),
            )
            self.assertIsNotNone(delta_arc)
            assert delta_arc is not None
            self.assertTrue(delta_arc.name.startswith(backup_manager.DELTA_BACKUP_PREFIX))
            self.assertTrue(backup_manager.is_delta_tar_backup(delta_arc))
            self.assertGreaterEqual(len(delta_events), 3)
            self.assertEqual(delta_events[-1][0], 100)

            with tarfile.open(delta_arc, "r:gz") as tf:
                names = [backup_manager._strip_dot_slash(m.name) for m in tf.getmembers()]
            self.assertEqual(names[0], backup_manager.DELTA_MANIFEST_NAME)
            self.assertIn("world/level.dat", names)
            self.assertIn("world/old_region.mca", names)
            self.assertNotIn("mods/untouched.jar", names)

            # Stage and apply incoming sync with live progress callback
            tid = "tid-delta-1"
            st_root = staging_dir_for(local_srv, tid)
            for item in plan["to_download"]:
                rel = item["path"]
                raw_bytes = (remote_srv / rel).read_bytes()
                write_staged_file_from_stream(st_root, rel, item["size"], item["sha256"], [raw_bytes])

            apply_events = []
            ok_a, msg_a = apply_staged_sync(
                local_srv,
                tid,
                manifest,
                plan,
                progress_cb=lambda p, m: apply_events.append((p, m)),
            )
            self.assertTrue(ok_a, msg_a)
            self.assertTrue(any(p >= 35 for p, _ in apply_events))
            self.assertEqual(apply_events[-1][0], 100)
            self.assertEqual((local_srv / "world" / "level.dat").read_bytes(), b"NEW_LEVEL_BYTES_V2")
            self.assertTrue((local_srv / "world" / "playerdata" / "new_player.dat").is_file())
            self.assertFalse((local_srv / "world" / "old_region.mca").exists())

            # Full list ignores delta by default; include_delta=True exposes both
            self.assertEqual(backup_manager.list_tar_backups(bkp_dir, include_delta=False), [])
            listed = backup_manager.list_tar_backups(bkp_dir, include_delta=True)
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0]["kind"], "delta")
            self.assertTrue(listed[0]["verified"])

            # Restore delta via restore_tar_backup (must auto-dispatch & NOT wipe untouched mods)
            ok_r, msg_r = backup_manager.restore_tar_backup(delta_arc, local_srv)
            self.assertTrue(ok_r, msg_r)
            self.assertEqual((local_srv / "world" / "level.dat").read_bytes(), b"OLD_LEVEL_BYTES")
            self.assertEqual((local_srv / "world" / "old_region.mca").read_bytes(), b"OLD_REGION_BYTES")
            self.assertFalse((local_srv / "world" / "playerdata" / "new_player.dat").exists())
            self.assertFalse((local_srv / "world" / "playerdata").exists())
            self.assertEqual((local_srv / "mods" / "untouched.jar").read_bytes(), b"UNCHANGED_MOD_DATA")

    def test_pre_sync_backup_modes_and_cli_no_backup_flag(self):
        import mc_cli
        from utils import backup_manager

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv = root / "server"
            bkp = root / "backups"
            (srv / "world").mkdir(parents=True, exist_ok=True)
            (srv / "world" / "level.dat").write_bytes(b"DATA_1")
            plan = {"to_download": [{"path": "world/level.dat", "size": 6, "sha256": "x"}], "to_delete": []}

            cfg_base = {"server_dir": str(srv), "backups_dir": str(bkp), "backup_retention": 3}
            self.assertIsNone(backup_manager.run_pre_sync_backup(cfg_base, srv, plan, backup_mode="off"))
            arc_delta = backup_manager.run_pre_sync_backup(cfg_base, srv, plan)
            self.assertIsNotNone(arc_delta)
            assert arc_delta is not None
            self.assertTrue(arc_delta.name.startswith(backup_manager.DELTA_BACKUP_PREFIX))

            arc_full = backup_manager.run_pre_sync_backup({**cfg_base, "pre_sync_backup": "full"}, srv, plan)
            self.assertIsNotNone(arc_full)
            assert arc_full is not None
            self.assertTrue(arc_full.name.startswith(backup_manager.TAR_BACKUP_PREFIX))

            # Verify --no-backup on `mcserver on local --no-backup` reaches cmd_pre_start
            seen_flags = {}
            def _fake_pre_start(c, *, no_handover=False, skip_backup=False):
                seen_flags["skip_backup"] = skip_backup
                return 0

            with mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")), \
                 mock.patch.object(mc_cli, "cmd_pre_start", side_effect=_fake_pre_start), \
                 mock.patch.object(mc_cli, "ui_is_live", return_value=False), \
                 mock.patch.object(mc_cli, "_local_post", return_value=(200, {"ok": True, "pid": 1234, "providers": {"results": {}, "addresses": {}}})):
                rc = mc_cli.cmd_win_on(
                    {"server_dir": str(srv), "backups_dir": str(bkp), "cluster_id": "test", "node_name": "TestNode"},
                    ["local", "--no-backup"],
                )
                self.assertEqual(rc, 0)
                self.assertTrue(seen_flags.get("skip_backup"))

    def test_status_box_no_truncation_alignment_and_help_box_ui(self):
        import os as _os
        from utils import tui

        long_srv = "/home/darkeeidea/Games/minecraft/minecraft server/darkeeidea_smp/cardboard-server"
        cfg = {
            "node_name": "Shivam",
            "node_id": "shivam-fedora",
            "os": "linux",
            "server_dir": long_srv,
            "cluster_id": "darkeeidea-smp",
            "enabled": True,
            "mc_port": 25565,
            "voicechat_port": 24454,
            "providers": {"playit_address": "lr-mystical.tun.ply.gg"},
        }
        own = {"owner_name": "Shivam", "owner_id": "shivam-fedora", "epoch": 25, "transfer_state": "idle", "last_backup_file": "bkp.tar.gz"}
        rt = {"running": False, "tcp_port_open": False, "udp_voicechat_open": False}
        ts = {"connected": True, "ipv4": "100.72.65.38"}
        cs = (True, "OK", {"owner_name": "Shivam", "epoch": 25, "mc_state": "stopped", "sync_state": "synced"})
        peers = [("samyank-win11", True, "OK", {
            "_endpoint": "100.105.88.41:7842",
            "runtime": {"running": False},
            "ownership": {"owner_id": "samyank-win11", "epoch": 23},
        })]

        # Narrow 84-col terminal must wrap long Server Dir cleanly WITHOUT clipping with '...'
        with mock.patch("shutil.get_terminal_size", return_value=_os.terminal_size((84, 30))), \
             mock.patch("sys.stdout", new_callable=io.StringIO) as buf_st:
            tui.print_status_box(cfg, own, rt, ts, cs, peers)
            out_st = buf_st.getvalue()
        plain_lines = [tui._ANSI_RE.sub("", ln) for ln in out_st.strip().splitlines()]
        self.assertEqual(len({len(ln) for ln in plain_lines}), 1)
        joined = "".join(plain_lines)
        self.assertIn("cardboard-server", joined)
        self.assertIn("Agent ONLINE (100.105.88.41)", joined)
        # Java TCP and Voice UDP values start at exact same column
        tcp_line = next(ln for ln in plain_lines if "Java TCP 25565:" in ln)
        udp_line = next(ln for ln in plain_lines if "Voice UDP 24454:" in ln)
        self.assertEqual(tcp_line.index("not listening"), udp_line.index("not listening"))

        # Boxed help UI in live mode: uniform box width & hides console when disabled
        with mock.patch.object(tui, "ui_is_live", return_value=True), \
             mock.patch("shutil.get_terminal_size", return_value=_os.terminal_size((98, 40))), \
             mock.patch("sys.stdout", new_callable=io.StringIO) as buf_help:
            tui.print_help_box("Linux", allow_console=False)
            out_help = tui._ANSI_RE.sub("", buf_help.getvalue())
        help_lines = [ln for ln in out_help.strip().splitlines() if ln]
        self.assertEqual(len({len(ln) for ln in help_lines}), 1)
        self.assertIn("SERVER LIFECYCLE", out_help)
        self.assertIn("mcserver restore [archive|index]", out_help)
        self.assertNotIn("mcserver console", out_help)

    def test_manifest_stat_cache_offline_dirty_detection_and_auto_sync_watcher(self):
        import time as _time
        from utils import cloud_sync
        from utils.cluster_api import OfflineAutoSyncWatcher, peer_has_unsynced_local_changes
        from utils.cluster_state import load_ownership, save_cluster_config, save_ownership
        from utils.sync_manifest import (
            build_manifest,
            has_local_stat_changes,
            load_manifest_cache,
            manifest_stat_cache_path,
            record_applied_manifest_cache,
            save_manifest_cache,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            st_dir = root / "state"
            smp = root / "smp"
            srv = smp / "server"
            bkp = smp / "backups"
            (srv / "mods").mkdir(parents=True, exist_ok=True)
            (srv / "world").mkdir(parents=True, exist_ok=True)
            for i in range(5):
                (srv / "mods" / f"static-{i}.jar").write_bytes(f"MOD{i}".encode() * 100)
            (srv / "world" / "level.dat").write_bytes(b"LVL_INITIAL")

            m1 = build_manifest(srv)
            cache_file = bkp.parent / ".mc-manifest-stat-cache.json"
            save_manifest_cache(cache_file, m1)

            # Edit ONLY 1 file -> cached build_manifest must read ONLY that 1 file from disk!
            _time.sleep(0.02)
            (srv / "mods" / "new-mod.jar").write_bytes(b"BRAND_NEW_MOD")
            hash_calls = []
            orig_sha = __import__("utils.sync_manifest", fromlist=["sha256_file"]).sha256_file
            def _counting_sha(fp, *a, **kw):
                hash_calls.append(Path(fp).name)
                return orig_sha(fp, *a, **kw)

            with mock.patch("utils.sync_manifest.sha256_file", side_effect=_counting_sha):
                m2 = build_manifest(srv, cached_manifest=load_manifest_cache(cache_file))
            self.assertEqual(hash_calls, ["new-mod.jar"])
            self.assertNotEqual(m1["manifest_sha256"], m2["manifest_sha256"])

            # Applied manifest cache matches local stats -> zero false offline dirty flags
            record_applied_manifest_cache(srv, cache_file, m2)
            self.assertFalse(has_local_stat_changes(srv, load_manifest_cache(cache_file), expected_manifest_sha=m2["manifest_sha256"]))

            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st_dir)}):
                cfg = save_cluster_config({
                    "enabled": True,
                    "cluster_id": "auto-sync-smp",
                    "node_id": "host-1",
                    "node_name": "Host1",
                    "smp_root": str(smp),
                    "server_dir": str(srv),
                    "backups_dir": str(bkp),
                    "mc_port": 26566,
                    "cluster_secret": "a" * 64,
                    "cloud_coordinator_url": "https://coord.example",
                    "cloud_blob_sas_url": "https://blob.example/container?sv=mock",
                    "auto_sync_offline_changes": True,
                })
                save_ownership({
                    "cluster_id": "auto-sync-smp",
                    "epoch": 4,
                    "owner_id": "host-1",
                    "owner_name": "Host1",
                    "mc_state": "stopped",
                    "transfer_state": "idle",
                    "last_manifest_sha256": m2["manifest_sha256"],
                })
                own = load_ownership(cfg)
                self.assertFalse(peer_has_unsynced_local_changes(cfg, own, {"running": False}))

                # Drop an offline mod -> peer_has_unsynced_local_changes flips True immediately!
                (srv / "mods" / "offline-mod.jar").write_bytes(b"OFFLINE_MOD_JAR")
                self.assertTrue(peer_has_unsynced_local_changes(cfg, own, {"running": False}))

                class _FakeMC:
                    def is_running(self):
                        return False

                watcher = OfflineAutoSyncWatcher(_FakeMC())
                pushed = []

                def _fake_push(c, *, backup_file="", progress_cb=None):
                    m3 = build_manifest(srv, cached_manifest=load_manifest_cache(manifest_stat_cache_path(c)))
                    save_manifest_cache(manifest_stat_cache_path(c), m3)
                    pushed.append(m3["manifest_sha256"])
                    return True, "ok", {"epoch": 5, "manifest_sha256": m3["manifest_sha256"]}

                with mock.patch.object(cloud_sync, "fetch_cloud_state", return_value=(True, "OK", {"owner_id": "host-1", "mc_state": "stopped", "manifest_sha256": m2["manifest_sha256"]})), \
                     mock.patch.object(cloud_sync, "push_server_to_cloud", side_effect=_fake_push):
                    self.assertEqual(watcher.step(), "settling")
                    self.assertEqual(pushed, [])
                    self.assertEqual(watcher.step(), "synced")
                    self.assertEqual(len(pushed), 1)
                    self.assertEqual(watcher.step(), "clean")
                    self.assertFalse(peer_has_unsynced_local_changes(cfg, load_ownership(cfg), {"running": False}))

    def test_multi_server_profiles_switch_join_remove_and_cloud_prefix(self):
        import mc_cli
        import setup_wizard
        from utils import cloud_sync
        from utils.cluster_state import list_server_profiles, load_cluster_config

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            st_host = root / "host_state"
            st_friend = root / "friend_state"
            srv1 = root / "servers" / "alpha" / "server"
            srv2 = root / "servers" / "skyblock" / "server"
            srv1.mkdir(parents=True, exist_ok=True)
            srv2.mkdir(parents=True, exist_ok=True)
            (srv1 / "paper-1.21.4.jar").write_bytes(b"ALPHA")
            (srv2 / "fabric-server-launch.jar").write_bytes(b"SKYBLOCK")

            shared_sas = "https://acct.blob.core.windows.net/shared-container?sv=2023-11-03&sig=mock"

            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st_host), "MC_PAIR_SKIP_AUTO_IP": "1"}), \
                 mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "mock")), \
                 mock.patch.object(setup_wizard, "register_cloud_peer", return_value=(True, "ok", {})), \
                 mock.patch.object(mc_cli, "register_cloud_peer", return_value=(True, "ok", {})):

                # 1. Create Profile 1 as legacy root first (simulating existing single-server user!)
                rc1 = mc_cli.main([
                    "setup", "--non-interactive", "--role", "host",
                    "--cluster", "alpha-smp", "--my-name", "Shivam", "--my-id", "shivam-pc",
                    "--server-path", str(srv1), "--mc-port", "25565",
                    "--cloud-url", "https://coord.example", "--cloud-sas", shared_sas,
                ])
                self.assertEqual(rc1, 0)
                c1 = load_cluster_config()
                self.assertEqual(c1["cluster_id"], "alpha-smp")
                self.assertEqual(c1["cloud_prefix"], "")
                port1 = int(c1["agent_port"])

                # 2. Add 2nd server sharing the SAME Azure container -> auto-migrates #1, picks new port, sets cloud_prefix!
                rc2 = mc_cli.main([
                    "setup", "--non-interactive", "--new-profile", "--profile", "skyblock",
                    "--role", "host", "--cluster", "skyblock-smp", "--my-name", "Shivam", "--my-id", "shivam-pc",
                    "--server-path", str(srv2), "--mc-port", "25566",
                    "--cloud-url", "https://coord.example", "--cloud-sas", shared_sas,
                ])
                self.assertEqual(rc2, 0)
                c2 = load_cluster_config()
                self.assertEqual(c2["cluster_id"], "skyblock-smp")
                self.assertEqual(c2["cloud_prefix"], "clusters/skyblock-smp")
                self.assertNotEqual(int(c2["agent_port"]), port1)

                profs = list_server_profiles()
                self.assertEqual({p["profile"] for p in profs}, {"alpha-smp", "skyblock"})

                # 3. Switching profiles with `mcserver use` & one-shot `--server` flag
                self.assertEqual(mc_cli.main(["use", "alpha-smp"]), 0)
                self.assertEqual(load_cluster_config()["cluster_id"], "alpha-smp")
                with mock.patch("sys.stdout", new_callable=io.StringIO) as buf_list:
                    self.assertEqual(mc_cli.main(["servers"]), 0)
                    out_list = buf_list.getvalue()
                self.assertIn("alpha-smp", out_list)
                self.assertIn("skyblock", out_list)

                # One-shot `--server skyblock status` must show skyblock WITHOUT changing active profile!
                with mock.patch("sys.stdout", new_callable=io.StringIO) as buf_st, \
                     mock.patch.object(mc_cli, "fetch_cloud_state", return_value=(True, "ok", {"epoch": 1, "owner_id": "shivam-pc", "mc_state": "stopped", "sync_state": "synced"})):
                    self.assertEqual(mc_cli.main(["--server", "skyblock", "status"]), 0)
                    self.assertIn("25566", buf_st.getvalue())
                self.assertEqual(load_cluster_config()["cluster_id"], "alpha-smp")

                # Verify cloud blob keys respect cloud_prefix cleanly
                self.assertEqual(cloud_sync._scoped_blob(c1, "objects/abc"), "objects/abc")
                self.assertEqual(cloud_sync._scoped_blob(c2, "objects/abc"), "clusters/skyblock-smp/objects/abc")

                # 4. Build invite tokens for BOTH clusters and ensure friend `pair-join` keeps both isolated!
                with mock.patch("sys.stdout", new_callable=io.StringIO) as b_t1:
                    self.assertEqual(mc_cli.main(["pair-init", "--invite"]), 0)
                    tok1 = next(ln.strip().split('"')[1] for ln in b_t1.getvalue().splitlines() if "MCHOST-PAIR-v1:" in ln)
                with mock.patch("sys.stdout", new_callable=io.StringIO) as b_t2:
                    self.assertEqual(mc_cli.main(["--server", "skyblock", "pair-init", "--invite"]), 0)
                    tok2 = next(ln.strip().split('"')[1] for ln in b_t2.getvalue().splitlines() if "MCHOST-PAIR-v1:" in ln)

            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st_friend), "MC_PAIR_SKIP_AUTO_IP": "1"}), \
                 mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "mock")), \
                 mock.patch.object(mc_cli, "register_cloud_peer", return_value=(True, "ok", {})):
                self.assertEqual(mc_cli.main(["pair-join", tok1, "--my-id", "friend-win11", "--my-name", "Friend", "--smp-root", str(root / "f_alpha")]), 0)
                self.assertEqual(mc_cli.main(["pair-join", tok2, "--my-id", "friend-win11", "--my-name", "Friend", "--smp-root", str(root / "f_sky")]), 0)
                f_profs = list_server_profiles()
                self.assertEqual(len(f_profs), 2)
                f_sky = load_cluster_config()
                self.assertEqual(f_sky["cluster_id"], "skyblock-smp")
                self.assertEqual(f_sky["cloud_prefix"], "clusters/skyblock-smp")

                # Removing profile deletes metadata only, never Minecraft files
                (srv2 / "world_marker.txt").write_text("KEEP", encoding="utf-8")
                self.assertEqual(mc_cli.main(["server-remove", "skyblock-smp"]), 0)
                self.assertEqual(len(list_server_profiles()), 1)
                self.assertTrue((srv2 / "world_marker.txt").is_file())

    def test_performance_optimizations_parallel_and_caching(self):
        import hashlib
        import time
        from utils import cluster_state, providers_win, sync_manifest

        # 1. query_peers_parallel executes concurrently and preserves order + split timeout
        def fake_query(_cfg, peer_id, timeout=(1.5, 4.0)):
            time.sleep(0.15)
            return True, "OK", {"node_id": peer_id, "timeout": timeout}

        t0 = time.monotonic()
        with mock.patch.object(cluster_state, "query_peer_status", side_effect=fake_query):
            rows = cluster_state.query_peers_parallel(
                {"peers": {"p1": {}, "p2": {}, "p3": {}, "p4": {}}},
                timeout=(1.5, 4.0),
            )
        elapsed = time.monotonic() - t0
        self.assertEqual([r[0] for r in rows], ["p1", "p2", "p3", "p4"])
        self.assertTrue(all(r[1] and r[3]["timeout"] == (1.5, 4.0) for r in rows))
        self.assertLess(elapsed, 0.45, f"Expected parallel peer scan, took {elapsed:.2f}s")

        # 2. build_manifest parallel uncached hashing is deterministic & matches SHA-256
        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp) / "srv"
            srv.mkdir()
            expected = {}
            for i in range(12):
                data = f"file-payload-{i}".encode("utf-8") * 64
                fp = srv / f"f_{i:02d}.bin"
                fp.write_bytes(data)
                expected[fp.name] = hashlib.sha256(data).hexdigest()
            manifest = sync_manifest.build_manifest(srv)
            self.assertTrue(sync_manifest.verify_manifest_digest(manifest))
            self.assertEqual(list(manifest["files"].keys()), sorted(expected.keys()))
            for k, sha in expected.items():
                self.assertEqual(manifest["files"][k]["sha256"], sha)

        # 3. collect_tailscale_info caches within TTL and skips duplicate subprocess calls
        fake_res = mock.Mock(returncode=0, stdout='{"BackendState":"Running","TailscaleIPs":["100.1.2.3"],"Self":{},"Peer":{}}')
        with mock.patch.object(providers_win, "find_tailscale_exe", return_value="/fake/tailscale"), \
             mock.patch.object(providers_win.subprocess, "run", return_value=fake_res) as m_run:
            providers_win._TS_CACHE_DATA = None
            info1 = providers_win.collect_tailscale_info(max_age_s=5.0)
            info2 = providers_win.collect_tailscale_info(max_age_s=5.0)
            self.assertEqual(info1["ipv4"], "100.1.2.3")
            self.assertEqual(info2["ipv4"], "100.1.2.3")
            self.assertEqual(m_run.call_count, 1)

        # 4. Windows mcserver.cmd direct Python fast-path & cloud_sync 24-worker download pool
        repo = Path(__file__).resolve().parent.parent
        cmd_txt = (repo / "windows" / "mcserver.cmd").read_text(encoding="utf-8")
        self.assertIn("python_path.txt", cmd_txt)
        self.assertIn("mc_cli.py", cmd_txt)
        ps1_txt = (repo / "windows" / "install-windows.ps1").read_text(encoding="utf-8")
        self.assertIn("python_path.txt", ps1_txt)
        cs_txt = (repo / "utils" / "cloud_sync.py").read_text(encoding="utf-8")
        self.assertIn("max_workers=24", cs_txt)


if __name__ == "__main__":
    unittest.main(verbosity=2)
