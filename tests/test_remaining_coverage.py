"""Additional edge-case & integration coverage for Windows/cross-platform paths."""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


class RemainingCoverageTests(unittest.TestCase):
    def test_hmac_verification_edge_cases(self):
        from utils.cluster_state import sign_cluster_headers, verify_cluster_headers

        secret = "f" * 64
        body = b'{"ok":true}'
        hdrs = sign_cluster_headers(secret, "POST", "/v1/cluster/handover/prepare", body, sender_id="node-a")

        # Valid
        ok, _ = verify_cluster_headers(secret, "POST", "/v1/cluster/handover/prepare", hdrs, body)
        self.assertTrue(ok)

        # Missing secret on server
        ok, msg = verify_cluster_headers("", "POST", "/v1/cluster/handover/prepare", hdrs, body)
        self.assertFalse(ok)
        self.assertIn("not configured", msg.lower())

        # Missing header
        bad_hdr = dict(hdrs)
        bad_hdr.pop("X-MC-Cluster-Sig")
        ok, msg = verify_cluster_headers(secret, "POST", "/v1/cluster/handover/prepare", bad_hdr, body)
        self.assertFalse(ok)
        self.assertIn("missing", msg.lower())

        # Invalid timestamp
        bad_ts = dict(hdrs)
        bad_ts["X-MC-Cluster-TS"] = "not-an-int"
        ok, msg = verify_cluster_headers(secret, "POST", "/v1/cluster/handover/prepare", bad_ts, body)
        self.assertFalse(ok)
        self.assertIn("timestamp", msg.lower())

        # Expired timestamp (>120s)
        old_hdr = dict(hdrs)
        old_hdr["X-MC-Cluster-TS"] = str(int(time.time()) - 300)
        ok, msg = verify_cluster_headers(secret, "POST", "/v1/cluster/handover/prepare", old_hdr, body)
        self.assertFalse(ok)
        self.assertIn("clock skew", msg.lower())

        # Body tamper / wrong method / wrong path
        self.assertFalse(verify_cluster_headers(secret, "POST", "/v1/cluster/handover/prepare", hdrs, b'{"ok":false}')[0])
        self.assertFalse(verify_cluster_headers(secret, "GET", "/v1/cluster/handover/prepare", hdrs, body)[0])
        self.assertFalse(verify_cluster_headers(secret, "POST", "/v1/cluster/other", hdrs, body)[0])

    def test_query_peers_parallel_edge_cases(self):
        from utils import cluster_state

        # Empty
        self.assertEqual(cluster_state.query_peers_parallel({"peers": {}}), [])

        # Single peer fast-path
        with mock.patch.object(cluster_state, "query_peer_status", return_value=(True, "OK", {"node_id": "solo"})):
            rows = cluster_state.query_peers_parallel({"peers": {"solo": {}}})
            self.assertEqual(rows, [("solo", True, "OK", {"node_id": "solo"})])

        # Mixed online, offline, exception; preserves order even when later peer responds first
        def fake_mixed(_cfg, pid, timeout=(1.5, 4.0)):
            if pid == "slow":
                time.sleep(0.12)
                return True, "OK", {"node_id": "slow"}
            if pid == "boom":
                raise RuntimeError("socket exploded")
            return False, "unreachable", {}

        with mock.patch.object(cluster_state, "query_peer_status", side_effect=fake_mixed):
            rows = cluster_state.query_peers_parallel({"peers": {"slow": {}, "boom": {}, "down": {}}})
        self.assertEqual([r[0] for r in rows], ["slow", "boom", "down"])
        self.assertTrue(rows[0][1])
        self.assertFalse(rows[1][1])
        self.assertIn("socket exploded", rows[1][2])
        self.assertFalse(rows[2][1])

        # Verify query_peer_status formats raw urllib3/socket tracebacks concisely
        cfg_err = {
            "node_id": "self-node",
            "cluster_secret": "s" * 64,
            "peers": {"p1": {"endpoints": ["100.1.2.3:7842", "192.168.1.5:7842"], "port": 7842}},
        }
        with mock.patch.object(
            cluster_state.requests,
            "get",
            side_effect=[
                ConnectionError("HTTPConnectionPool(host='100.1.2.3', port=7842): ConnectTimeoutError(<HTTPConnection at 0x1234>, 'timed out')"),
                ConnectionError("[Errno 111] Connection refused"),
            ],
        ):
            ok_q, msg_q, _ = cluster_state.query_peer_status(cfg_err, "p1")
        self.assertFalse(ok_q)
        self.assertIn("100.1.2.3:7842: timed out", msg_q)
        self.assertIn("192.168.1.5:7842: connection refused", msg_q)
        self.assertNotIn("HTTPConnectionPool", msg_q)

    def test_evaluate_local_start_safety_all_branches(self):
        from utils import cluster_state

        base_cfg = {"enabled": True, "node_id": "me", "cluster_secret": "s" * 64, "peers": {"peer-1": {}}}
        base_own = {"owner_id": "me", "owner_name": "Me", "epoch": 5, "transfer_state": "idle", "mc_state": "stopped"}
        idle_rt = {"running": False, "java_pids": [], "tcp_port_open": False}

        # Standalone always allowed
        self.assertTrue(cluster_state.evaluate_local_start_safety({"enabled": False, "node_id": "me"}, base_own, idle_rt)["can_start"])

        # Missing secret
        no_sec = dict(base_cfg, cluster_secret="")
        self.assertFalse(cluster_state.evaluate_local_start_safety(no_sec, base_own, idle_rt)["can_start"])

        # Active transfer_state != idle
        busy_own = dict(base_own, transfer_state="preparing")
        self.assertFalse(cluster_state.evaluate_local_start_safety(base_cfg, busy_own, idle_rt)["can_start"])

        # Wrong owner -> needs_handover=True
        other_own = dict(base_own, owner_id="peer-1", owner_name="Peer1")
        res = cluster_state.evaluate_local_start_safety(base_cfg, other_own, idle_rt)
        self.assertFalse(res["can_start"])
        self.assertTrue(res["needs_handover"])

        # Peer running MC -> fail-closed
        with mock.patch.object(cluster_state, "query_peer_status", return_value=(True, "OK", {"ownership": {"epoch": 5, "owner_id": "me"}, "runtime": {"running": True}})):
            self.assertFalse(cluster_state.evaluate_local_start_safety(base_cfg, base_own, idle_rt)["can_start"])

        # Peer has higher epoch -> fail-closed
        with mock.patch.object(cluster_state, "query_peer_status", return_value=(True, "OK", {"ownership": {"epoch": 7, "owner_id": "peer-1"}, "runtime": {"running": False}})):
            res_hi = cluster_state.evaluate_local_start_safety(base_cfg, base_own, idle_rt)
            self.assertFalse(res_hi["can_start"])
            self.assertTrue(res_hi["needs_handover"])

        # Split-brain: same epoch, different owner
        with mock.patch.object(cluster_state, "query_peer_status", return_value=(True, "OK", {"ownership": {"epoch": 5, "owner_id": "peer-1"}, "runtime": {"running": False}})):
            res_sb = cluster_state.evaluate_local_start_safety(base_cfg, base_own, idle_rt)
            self.assertFalse(res_sb["can_start"])
            self.assertIn("split-brain", res_sb["reason"].lower())

        # Unclean previous exit recovery
        crash_own = dict(base_own, mc_state="running")
        with mock.patch.object(cluster_state, "query_peer_status", return_value=(False, "offline", {})):
            res_cr = cluster_state.evaluate_local_start_safety(base_cfg, crash_own, idle_rt)
            self.assertTrue(res_cr["can_start"])
            self.assertTrue(res_cr["unclean_previous_exit"])

    def test_manifest_stat_cache_fingerprint_and_empty_dirs(self):
        from utils import sync_manifest

        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp) / "srv"
            (srv / "world").mkdir(parents=True)
            (srv / "empty_persist").mkdir(parents=True)
            (srv / "world" / "a.dat").write_bytes(b"ALPHA")
            (srv / "world" / "b.dat").write_bytes(b"BETA")
            (srv / "server.jar").write_bytes(b"JAR")

            fp1 = sync_manifest.compute_local_stat_fingerprint(srv)
            m1 = sync_manifest.build_manifest(srv)
            self.assertIn("empty_persist", m1["empty_dirs"])

            cache_path = Path(tmp) / "stat_cache.json"
            sync_manifest.save_manifest_cache(cache_path, m1)
            cached = sync_manifest.load_manifest_cache(cache_path)
            self.assertIsNotNone(cached)
            self.assertFalse(sync_manifest.has_local_stat_changes(srv, cached, expected_manifest_sha=m1["manifest_sha256"]))

            # Build with cache -> ZERO calls to sha256_file
            with mock.patch.object(sync_manifest, "sha256_file", side_effect=AssertionError("should use cache")):
                m_cached = sync_manifest.build_manifest(srv, cached_manifest=cached)
            self.assertEqual(m_cached["manifest_sha256"], m1["manifest_sha256"])

            # Mutate two files -> only those two re-hashed in parallel
            (srv / "world" / "a.dat").write_bytes(b"ALPHA_MODIFIED")
            (srv / "world" / "b.dat").write_bytes(b"BETA_MODIFIED")
            self.assertNotEqual(sync_manifest.compute_local_stat_fingerprint(srv), fp1)
            self.assertTrue(sync_manifest.has_local_stat_changes(srv, cached))

            hashed_names: list[str] = []
            real_sha = sync_manifest.sha256_file

            def spy_sha(p):
                hashed_names.append(p.name)
                return real_sha(p)

            with mock.patch.object(sync_manifest, "sha256_file", side_effect=spy_sha):
                m2 = sync_manifest.build_manifest(srv, cached_manifest=cached)
            self.assertEqual(sorted(hashed_names), ["a.dat", "b.dat"])
            self.assertNotEqual(m2["manifest_sha256"], m1["manifest_sha256"])
            self.assertEqual(m2["files"]["world/a.dat"]["sha256"], hashlib.sha256(b"ALPHA_MODIFIED").hexdigest())

    def test_tailscale_cache_invalidation_and_peer_path_parsing(self):
        from utils import providers_win

        payload_p2p = json.dumps({
            "BackendState": "Running",
            "TailscaleIPs": ["100.64.1.1"],
            "Self": {"TailscaleIPs": ["100.64.1.1"]},
            "Peer": {
                "1": {"HostName": "p-direct", "TailscaleIPs": ["100.64.1.2"], "Active": True, "CurAddr": "1.2.3.4:41641"},
                "2": {"HostName": "p-relay", "TailscaleIPs": ["100.64.1.3"], "Active": True, "Relay": "bom"},
                "3": {"HostName": "p-idle", "TailscaleIPs": ["100.64.1.4"], "Online": True},
                "4": {"HostName": "p-off", "TailscaleIPs": ["100.64.1.5"], "Online": False},
            },
        })
        payload_down = json.dumps({"BackendState": "Stopped", "TailscaleIPs": [], "Self": {}, "Peer": {}})

        providers_win._TS_CACHE_DATA = None
        with mock.patch.object(providers_win, "find_tailscale_exe", return_value="/ts/a"), \
             mock.patch.object(providers_win.subprocess, "run", return_value=mock.Mock(returncode=0, stdout=payload_p2p)) as m_run:
            info = providers_win.collect_tailscale_info(max_age_s=10.0)
            self.assertTrue(info["connected"])
            self.assertEqual(info["p2p_state"], "Direct P2P")
            self.assertIn("p-direct", info["p2p_detail"])
            self.assertTrue(any("DERP Relay (bom)" in r for r in info["peers"]))
            self.assertTrue(any("Online/Idle" in r for r in info["peers"]))
            self.assertTrue(any("Offline" in r for r in info["peers"]))
            # Cache hit
            providers_win.collect_tailscale_info(max_age_s=10.0)
            self.assertEqual(m_run.call_count, 1)
            # max_age_s=0 bypasses cache
            providers_win.collect_tailscale_info(max_age_s=0.0)
            self.assertEqual(m_run.call_count, 2)

        # Changing exe path invalidates cache immediately
        with mock.patch.object(providers_win, "find_tailscale_exe", return_value="/ts/b"), \
             mock.patch.object(providers_win.subprocess, "run", return_value=mock.Mock(returncode=0, stdout=payload_down)) as m_run2:
            info_b = providers_win.collect_tailscale_info(max_age_s=10.0)
            self.assertFalse(info_b["connected"])
            self.assertEqual(info_b["backend_state"], "Stopped")
            self.assertEqual(m_run2.call_count, 1)

    def test_providers_apply_and_status_snapshot(self):
        from utils import providers_win

        pm = providers_win.WindowsProviderManager()
        cfg = {"mc_port": 25570, "voicechat_port": 24455, "providers": {"playit_address": "demo.ply.gg"}}
        with mock.patch.object(providers_win, "collect_tailscale_info", return_value={"connected": True, "ipv4": "100.70.0.5", "backend_state": "Running"}), \
             mock.patch.object(providers_win, "is_port_listening_udp", return_value=True), \
             mock.patch.object(providers_win, "is_port_listening_tcp", return_value=True), \
             mock.patch.object(providers_win, "get_lan_ipv4", return_value="192.168.1.50"):
            res = pm.apply_providers(cfg, ["tailscale", "azure"])
            self.assertTrue(res["results"]["tailscale"]["ok"])
            self.assertFalse(res["results"]["azure"]["ok"])  # missing relay_ssh config
            self.assertEqual(res["addresses"]["tailscale"], "100.70.0.5:25570")
            self.assertIn("24455 (UDP)", res["addresses"]["voicechat_tailscale"])
            self.assertEqual(res["addresses"]["lan"], "192.168.1.50:25570")

            snap = pm.status_snapshot(cfg)
            self.assertTrue(snap["ports"]["tcp_listening"])
            self.assertTrue(snap["ports"]["udp_listening"])
            self.assertEqual(snap["playit_address"], "demo.ply.gg")

    def test_backup_manager_custom_level_name_zip_and_retention(self):
        from utils import backup_manager

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv = root / "srv"
            bkp = root / "bkp"
            srv.mkdir()
            (srv / "server.properties").write_text("level-name=my_custom_world\n", encoding="utf-8")
            (srv / "my_custom_world").mkdir()
            (srv / "my_custom_world" / "level.dat").write_bytes(b"CUSTOM_WORLD")
            (srv / "server.jar").write_bytes(b"JAR")

            dirs = backup_manager.get_world_dirs(srv)
            self.assertEqual(dirs[:3], ["my_custom_world", "my_custom_world_nether", "my_custom_world_the_end"])

            # Legacy zip backup & restore
            zpath = backup_manager.create_timestamped_backup(srv, bkp, keep=2)
            self.assertIsNotNone(zpath)
            assert zpath is not None
            self.assertTrue(zipfile.is_zipfile(zpath))
            (srv / "my_custom_world" / "level.dat").write_bytes(b"BROKEN")
            self.assertTrue(backup_manager.restore_backup(zpath, srv))
            self.assertEqual((srv / "my_custom_world" / "level.dat").read_bytes(), b"CUSTOM_WORLD")

            # Missing/malformed checksum refusal
            arc = backup_manager.create_verified_tar_backup(srv, bkp, keep=2)
            sha_file = Path(f"{arc}.sha256")
            sha_file.write_text("BAD\n", encoding="utf-8")
            ok_v, msg_v = backup_manager.verify_tar_backup(arc)
            self.assertFalse(ok_v)
            self.assertIn("malformed", msg_v.lower())
            sha_file.unlink()
            self.assertFalse(backup_manager.verify_tar_backup(arc)[0])

    def test_handover_abort_and_redirect_loop_guard(self):
        from utils import handover
        from utils.cluster_state import load_ownership, save_cluster_config, save_ownership

        with tempfile.TemporaryDirectory() as tmp:
            st = Path(tmp) / "state"
            srv = Path(tmp) / "srv"
            srv.mkdir()
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st)}):
                cfg = save_cluster_config({
                    "enabled": True, "node_id": "node-a", "node_name": "NodeA",
                    "cluster_secret": "e" * 64, "server_dir": str(srv),
                    "backups_dir": str(Path(tmp) / "bkp"),
                    "peers": {"node-b": {"endpoints": ["127.0.0.1:1"]}, "node-c": {"endpoints": ["127.0.0.1:2"]}},
                })
                save_ownership({
                    "cluster_id": "my-smp", "epoch": 2, "owner_id": "node-a",
                    "owner_name": "NodeA", "transfer_state": "transferring",
                    "transfer_id": "tid-1", "pending_new_owner": "node-b",
                })
                # Wrong transfer_id must NOT abort active transfer
                handover.handle_handover_abort(cfg, {"transfer_id": "wrong-tid"})
                self.assertEqual(load_ownership(cfg)["transfer_state"], "transferring")
                # Matching transfer_id resets cleanly
                handover.handle_handover_abort(cfg, {"transfer_id": "tid-1"})
                self.assertEqual(load_ownership(cfg)["transfer_state"], "idle")

                # Redirect loop B -> C -> B rejected cleanly
                def fake_loop(_cfg, pid, timeout=8.0):
                    nxt = "node-c" if pid == "node-b" else "node-b"
                    return True, "OK", {"_endpoint": "127.0.0.1:1", "ownership": {"epoch": 5, "owner_id": nxt, "owner_name": nxt}, "runtime": {"running": False}}

                with mock.patch.object(handover, "query_peer_status", side_effect=fake_loop), \
                     mock.patch.object(handover, "query_peers_parallel", return_value=[]):
                    ok_h, msg_h, _ = handover.perform_handover_to_me(cfg, expected_owner_id="node-b")
                self.assertFalse(ok_h)
                self.assertIn("loop", msg_h.lower())

    def test_kick_and_leave_safety_refusals(self):
        import mc_cli
        from utils.cluster_state import save_cluster_config, save_ownership

        with tempfile.TemporaryDirectory() as tmp:
            st = Path(tmp) / "state"
            srv = Path(tmp) / "srv"
            srv.mkdir()
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st)}), \
                 mock.patch("sys.stderr", io.StringIO()):
                cfg = save_cluster_config({
                    "enabled": True, "node_id": "node-a", "node_name": "NodeA",
                    "cluster_secret": "d" * 64, "server_dir": str(srv),
                    "backups_dir": str(Path(tmp) / "bkp"),
                    "peers": {"node-b": {"endpoints": ["127.0.0.1:1"]}},
                })
                save_ownership({"cluster_id": "my-smp", "epoch": 1, "owner_id": "node-b", "mc_state": "stopped", "transfer_state": "idle"})
                # Cannot kick self
                self.assertEqual(mc_cli.cmd_kick(cfg, "node-a"), 1)
                # Cannot kick active owner without --force
                self.assertEqual(mc_cli.cmd_kick(cfg, "node-b", force=False), 1)
                # Cannot leave while active owner with peers without --force-abandon
                save_ownership({"cluster_id": "my-smp", "epoch": 1, "owner_id": "node-a", "mc_state": "stopped", "transfer_state": "idle"})
                self.assertEqual(mc_cli.cmd_leave(cfg, force_abandon=False), 1)

    @unittest.skipUnless(os.name == "nt", "Windows mcserver.cmd wrapper test")
    def test_windows_mcserver_cmd_fast_path_and_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "mc host manager"  # deliberate spaces!
            bin_d = base / "bin"
            scr_d = base / "scripts"
            rep_d = base / "repo"
            bin_d.mkdir(parents=True)
            scr_d.mkdir(parents=True)
            rep_d.mkdir(parents=True)
            shutil.copy2(REPO_ROOT / "windows" / "mcserver.cmd", bin_d / "mcserver.cmd")
            shutil.copy2(REPO_ROOT / "windows" / "mcserver.ps1", scr_d / "mcserver.ps1")
            shutil.copy2(REPO_ROOT / "mc_cli.py", rep_d / "mc_cli.py")
            shutil.copytree(REPO_ROOT / "utils", rep_d / "utils")

            py_txt = base / "python_path.txt"
            py_txt.write_text(sys.executable, encoding="utf-8")

            # Direct Python fast-path: no-arg help + bad command exit 1
            r_noarg = subprocess.run(["cmd.exe", "/c", str(bin_d / "mcserver.cmd")], capture_output=True, text=True, check=False)
            self.assertEqual(r_noarg.returncode, 0, r_noarg.stderr)
            self.assertIn("MCServer CLI", r_noarg.stdout)

            r_bad = subprocess.run(["cmd.exe", "/c", str(bin_d / "mcserver.cmd"), "not-a-real-cmd"], capture_output=True, text=True, check=False)
            self.assertEqual(r_bad.returncode, 1)

            # Fallback to PowerShell when python_path.txt is absent
            py_txt.unlink()
            r_fb = subprocess.run(["cmd.exe", "/c", str(bin_d / "mcserver.cmd"), "help"], capture_output=True, text=True, check=False)
            self.assertEqual(r_fb.returncode, 0, r_fb.stderr)
            self.assertIn("MCServer CLI", r_fb.stdout)

    def test_playit_ui_status_and_systemd_tty_fallback(self):
        import mc_cli
        from utils import tui

        cfg = {
            "node_id": "shivam-fedora",
            "node_name": "Shivam",
            "os": "linux",
            "server_dir": "/tmp/srv",
            "cluster_id": "darkeeidea-smp",
            "enabled": True,
            "mc_port": 25565,
            "voicechat_port": 24454,
            "providers": {"playit_address": "lr-mystical.tun.ply.gg"},
        }
        # Startup summary when Playit fails must NOT claim "Check Playit tunnel output"
        prov_fail = {
            "results": {"playit": {"ok": False, "msg": "Needs sudo ('sudo systemctl start playit.service')"}},
            "addresses": {},
        }
        with mock.patch("sys.stdout", new_callable=io.StringIO) as buf:
            tui.print_startup_summary(cfg, "crossplay", ["playit"], prov_fail, 12345, 2.5, "192.168.0.7", {})
            out = tui._ANSI_RE.sub("", buf.getvalue())
        self.assertIn("Not running (start failed)", out)
        self.assertNotIn("Check Playit tunnel output", out)

        # print_status_box shows Stopped vs Running explicitly
        own = {"owner_name": "Shivam", "owner_id": "shivam-fedora", "epoch": 28, "transfer_state": "idle", "last_backup_file": "b.tar.gz"}
        rt = {"running": True, "tcp_port_open": True, "udp_voicechat_open": True}
        ts = {"connected": True, "ipv4": "100.72.65.38"}
        with mock.patch("sys.stdout", new_callable=io.StringIO) as buf_off:
            tui.print_status_box(cfg, own, rt, ts, None, [], playit_running=False, playit_address="lr-mystical.tun.ply.gg")
            out_off = tui._ANSI_RE.sub("", buf_off.getvalue())
        self.assertIn("Stopped (lr-mystical.tun.ply.gg)", out_off)

        with mock.patch("sys.stdout", new_callable=io.StringIO) as buf_on:
            tui.print_status_box(cfg, own, rt, ts, None, [], playit_running=True, playit_address="lr-mystical.tun.ply.gg")
            out_on = tui._ANSI_RE.sub("", buf_on.getvalue())
        self.assertIn("Running (lr-mystical.tun.ply.gg)", out_on)

        # TTY systemd stop helper invokes interactive sudo only when sudo -n cannot stop
        calls = []
        active = {"on": True}

        def fake_subproc(cmd, **_kwargs):
            calls.append(cmd)
            r = mock.Mock()
            if cmd == ["sudo", "-n", "systemctl", "stop", "playit.service"]:
                r.returncode = 1
            elif cmd == ["sudo", "systemctl", "stop", "playit.service"]:
                active["on"] = False
                r.returncode = 0
            else:
                r.returncode = 0
            return r

        with mock.patch.object(mc_cli, "has_systemd_playit", return_value=True), \
             mock.patch.object(mc_cli, "_systemd_playit_active", side_effect=lambda: active["on"]), \
             mock.patch.object(mc_cli.sys.stdin, "isatty", return_value=True), \
             mock.patch.object(mc_cli.subprocess, "run", side_effect=fake_subproc), \
             mock.patch("sys.stdout", io.StringIO()):
            cleaned = mc_cli._stop_systemd_playit_if_needed()
        self.assertTrue(cleaned)
        self.assertEqual(calls, [
            ["sudo", "-n", "systemctl", "stop", "playit.service"],
            ["sudo", "systemctl", "stop", "playit.service"],
        ])

    def test_console_separate_window_launch_and_fallback(self):
        import mc_cli

        cfg = {
            "node_id": "shivam-fedora",
            "cluster_id": "darkeeidea-smp",
            "profile_name": "darkeeidea-smp",
            "allow_console": True,
            "agent_port": 19999,
        }
        launched = []

        def fake_popen(cmd, **_kwargs):
            launched.append(cmd)
            p = mock.Mock()
            p.poll.return_value = 0
            return p

        with mock.patch.object(mc_cli, "is_console_allowed", return_value=True), \
             mock.patch.object(mc_cli, "_agent_alive", return_value=True), \
             mock.patch.object(mc_cli, "_local_get", return_value=(200, {"running": True, "logs": ["Done!"]})), \
             mock.patch.object(mc_cli, "find_profile", return_value={"profile": "darkeeidea-smp"}), \
             mock.patch.object(mc_cli.os, "name", "posix"), \
             mock.patch.object(mc_cli.shutil, "which", side_effect=lambda b: "/usr/bin/ptyxis" if b == "ptyxis" else None), \
             mock.patch.object(mc_cli.subprocess, "Popen", side_effect=fake_popen), \
             mock.patch.object(mc_cli.time, "sleep", return_value=None), \
             mock.patch("sys.stdout", new_callable=io.StringIO) as buf:
            rc = mc_cli.cmd_win_console(cfg, force_window=True)

        self.assertEqual(rc, 0)
        self.assertIn("Opened Minecraft console in a new window", buf.getvalue())
        self.assertEqual(len(launched), 1)
        self.assertEqual(launched[0][:4], ["/usr/bin/ptyxis", "--new-window", "-T", "Minecraft Console (darkeeidea-smp)"])
        self.assertIn("--server", launched[0])
        self.assertIn("--inline", launched[0])
        self.assertIn("--pause-on-stop", launched[0])

        # Fallback inline when no GUI terminal emulator exists
        with mock.patch.object(mc_cli, "is_console_allowed", return_value=True), \
             mock.patch.object(mc_cli, "_agent_alive", return_value=True), \
             mock.patch.object(mc_cli, "_local_get", return_value=(200, {"running": True, "logs": ["Server ready"]})), \
             mock.patch.object(mc_cli.os, "name", "posix"), \
             mock.patch.object(mc_cli.shutil, "which", return_value=None), \
             mock.patch("sys.stdin", io.StringIO(".detach\n")), \
             mock.patch("sys.stdout", new_callable=io.StringIO) as buf_fb:
            rc_fb = mc_cli.cmd_win_console(cfg, force_window=True)

        self.assertEqual(rc_fb, 0)
        self.assertIn("Could not open separate console window", buf_fb.getvalue())
        self.assertIn("Server ready", buf_fb.getvalue())
        self.assertIn("Detached from console", buf_fb.getvalue())

    def test_differential_backup_all_pruning_and_restore(self):
        import tarfile
        import mc_cli
        from utils import backup_manager
        from utils.cluster_state import save_cluster_config

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            st = root / "state"
            srv = root / "srv"
            bkp = root / "backups"
            (srv / "world").mkdir(parents=True)
            (srv / "mods").mkdir(parents=True)
            (srv / "world" / "level.dat").write_bytes(b"LVL_V1")
            (srv / "world" / "old_file.txt").write_text("remove me later", encoding="utf-8")
            (srv / "mods" / "big.jar").write_bytes(b"MOD_BYTES_" * 2000)

            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st), "MCSERVER_PLAIN_UI": "1"}), \
                 mock.patch("sys.stdout", io.StringIO()), \
                 mock.patch("sys.stderr", io.StringIO()):
                save_cluster_config({
                    "enabled": False,
                    "node_id": "test-node",
                    "node_name": "TestNode",
                    "server_dir": str(srv),
                    "backups_dir": str(bkp),
                    "server_jar": "server.jar",
                    "mc_port": 39991,
                    "backup_retention": 10,
                })
                # Invalid flag rejected cleanly with exit code 2
                self.assertEqual(mc_cli.main(["backup", "bogus"]), 2)

                # 1. First `mcserver backup` with no base creates Full baseline automatically
                self.assertEqual(mc_cli.main(["backup"]), 0)
                fulls = list(bkp.glob("minecraft-server-*.tar.gz"))
                self.assertEqual(len(fulls), 1)
                base_arc = fulls[0]

                # 2. Running `mcserver backup` again with zero changes skips creating duplicate archive
                self.assertEqual(mc_cli.main(["backup"]), 0)
                self.assertEqual(list(bkp.glob("diff-backup-*.tar.gz")), [])

                # 3. Modify + add + delete -> `mcserver backup` creates a small diff-backup excluding unchanged mods/big.jar
                (srv / "world" / "level.dat").write_bytes(b"LVL_V2_UPDATED")
                (srv / "world" / "new_region.mca").write_bytes(b"NEW_REGION")
                (srv / "world" / "old_file.txt").unlink()
                self.assertEqual(mc_cli.main(["backup"]), 0)
                diffs = list(bkp.glob("diff-backup-*.tar.gz"))
                self.assertEqual(len(diffs), 1)
                diff_arc = diffs[0]
                with tarfile.open(diff_arc, "r:gz") as tf:
                    names = [backup_manager._strip_dot_slash(m.name) for m in tf.getmembers()]
                self.assertIn(".mc-diff-manifest.json", names)
                self.assertIn("world/level.dat", names)
                self.assertIn("world/new_region.mca", names)
                self.assertNotIn("mods/big.jar", names)

                # 4. Corrupt server further, then restore via `mcserver restore 1` (newest = diff_arc)
                (srv / "world" / "level.dat").write_bytes(b"BROKEN_LVL")
                (srv / "world" / "extra_junk.txt").write_text("should disappear", encoding="utf-8")
                (srv / "world" / "new_region.mca").unlink()
                self.assertEqual(mc_cli.main(["restore", "1"]), 0)
                self.assertEqual((srv / "world" / "level.dat").read_bytes(), b"LVL_V2_UPDATED")
                self.assertEqual((srv / "world" / "new_region.mca").read_bytes(), b"NEW_REGION")
                self.assertFalse((srv / "world" / "old_file.txt").exists())
                self.assertFalse((srv / "world" / "extra_junk.txt").exists())
                self.assertTrue((srv / "mods" / "big.jar").is_file())
                self.assertFalse((srv / ".mc-backup-manifest.json").exists())
                self.assertFalse((srv / ".mc-diff-manifest.json").exists())

                # 5. Tampering diff sha256 or hiding base refuses restore WITHOUT harming server
                sha_p = Path(f"{diff_arc}.sha256")
                orig_sha_txt = sha_p.read_text(encoding="utf-8")
                sha_p.write_text("0" * 64 + f"  {diff_arc.name}\n", encoding="utf-8")
                ok_bad, _ = backup_manager.restore_tar_backup(diff_arc, srv)
                self.assertFalse(ok_bad)
                sha_p.write_text(orig_sha_txt, encoding="utf-8")

                # Temporarily hide base full archive -> diff restore must refuse cleanly
                hidden_base = root / "hidden_base.tar.gz"
                shutil.move(str(base_arc), str(hidden_base))
                ok_nobase, msg_nobase = backup_manager.restore_tar_backup(diff_arc, srv)
                self.assertFalse(ok_nobase)
                self.assertIn("base", msg_nobase.lower())
                shutil.move(str(hidden_base), str(base_arc))

                # 6. `mcserver backup all` creates an explicit Full archive; keep=1 must preserve `base_arc` while `diff_arc` exists!
                backup_manager.create_smart_backup(srv, bkp, mode="all", keep=1)
                self.assertTrue(base_arc.is_file())
                fulls_after = sorted(bkp.glob("minecraft-server-*.tar.gz"))
                self.assertEqual(len(fulls_after), 2)

                # Once a newer diff supersedes & prunes `diff_arc` (keep=1), old `base_arc` can be pruned cleanly
                (srv / "world" / "level.dat").write_bytes(b"LVL_V3")
                diff2_res = backup_manager.create_smart_backup(srv, bkp, mode="diff", keep=1)
                self.assertEqual(diff2_res["kind"], "diff")
                self.assertFalse(diff_arc.exists())
                self.assertFalse(base_arc.exists())

                # 7. Legacy Full archive (without .mc-backup-manifest.json) also works as diff base
                leg_arc = root / "legacy-bkp" / "minecraft-server-2026-01-01_00-00-00.tar.gz"
                leg_arc.parent.mkdir(parents=True)
                with tarfile.open(leg_arc, "w:gz") as tf:
                    tf.add(srv / "world" / "level.dat", arcname="./world/level.dat")
                Path(f"{leg_arc}.sha256").write_text(
                    f"{backup_manager.sha256_file(leg_arc)}  {leg_arc.name}\n",
                    encoding="utf-8",
                )
                (srv / "world" / "level.dat").write_bytes(b"LVL_V4_LEGACY_DIFF")
                leg_diff = backup_manager.create_smart_backup(srv, leg_arc.parent, mode="diff", keep=5)
                self.assertEqual(leg_diff["kind"], "diff")
                self.assertEqual(leg_diff["base_archive"], leg_arc.name)
                (srv / "world" / "level.dat").write_bytes(b"SCRATCHED")
                ok_ld, msg_ld = backup_manager.restore_tar_backup(leg_diff["archive"], srv)
                self.assertTrue(ok_ld, msg_ld)
                self.assertEqual((srv / "world" / "level.dat").read_bytes(), b"LVL_V4_LEGACY_DIFF")


if __name__ == "__main__":
    unittest.main(verbosity=2)
