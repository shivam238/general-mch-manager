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


def _find_working_bash() -> str | None:
    import shutil
    cands = []
    if os.name == "nt":
        for p in (r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files\Git\usr\bin\bash.exe"):
            if Path(p).is_file():
                cands.append(p)
    w = shutil.which("bash")
    if w and w not in cands:
        cands.append(w)
    for b in cands:
        try:
            r = subprocess.run([b, "-c", "true"], capture_output=True, text=True, timeout=5, check=False)
            if r.returncode == 0:
                return b
        except Exception:
            pass
    return None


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

            # Legacy zip backup & atomic staged restore (preserves extra world dims & intact on failure)
            (srv / "my_custom_world_nether").mkdir()
            (srv / "my_custom_world_nether" / "nether.dat").write_bytes(b"KEEP_NETHER")
            zpath = backup_manager.create_timestamped_backup(srv, bkp, keep=2)
            self.assertIsNotNone(zpath)
            assert zpath is not None
            self.assertTrue(zipfile.is_zipfile(zpath))

            # Build a zip containing ONLY my_custom_world/ so my_custom_world_nether/ MUST survive restore
            only_overworld_zip = bkp / "overworld-only.zip"
            with zipfile.ZipFile(only_overworld_zip, "w") as zf:
                zf.write(srv / "my_custom_world" / "level.dat", arcname="my_custom_world/level.dat")

            (srv / "my_custom_world" / "level.dat").write_bytes(b"BROKEN")
            self.assertTrue(backup_manager.restore_backup(only_overworld_zip, srv))
            self.assertEqual((srv / "my_custom_world" / "level.dat").read_bytes(), b"CUSTOM_WORLD")
            self.assertEqual((srv / "my_custom_world_nether" / "nether.dat").read_bytes(), b"KEEP_NETHER")

            # Simulated extraction failure mid-restore MUST leave existing world untouched & clean staging
            (srv / "my_custom_world" / "level.dat").write_bytes(b"PRE_FAIL_STATE")
            with mock.patch("zipfile.ZipFile.open", side_effect=OSError("No space left")):
                self.assertFalse(backup_manager.restore_backup(zpath, srv))
            self.assertEqual((srv / "my_custom_world" / "level.dat").read_bytes(), b"PRE_FAIL_STATE")
            self.assertEqual(list(srv.glob(".zip-restore-*")), [])

            # If swap fails AND rollback move back fails (e.g. file lock), rollback_root MUST NOT be deleted
            real_replace = backup_manager.os.replace
            calls = {"n": 0}

            def flaky_replace(src, dst):
                calls["n"] += 1
                src_s = str(src)
                dst_s = str(dst)
                # 1st call moves old world -> .zip-restore-rollback-* (let succeed)
                # 2nd call moves staged new world -> dst (fail!)
                # 3rd call attempts rollback .zip-restore-rollback-* -> dst (fail too!)
                if calls["n"] >= 2 and (".zip-restore-" in src_s or ".zip-restore-" in dst_s):
                    raise PermissionError("Simulated lock during swap/rollback")
                return real_replace(src, dst)

            err_buf = io.StringIO()
            with mock.patch("utils.backup_manager.os.replace", side_effect=flaky_replace), \
                 mock.patch("sys.stderr", err_buf):
                self.assertFalse(backup_manager.restore_backup(only_overworld_zip, srv))
            rb_dirs = list(srv.glob(".zip-restore-rollback-*"))
            self.assertEqual(len(rb_dirs), 1)
            self.assertEqual((rb_dirs[0] / "my_custom_world" / "level.dat").read_bytes(), b"PRE_FAIL_STATE")
            self.assertIn(str(rb_dirs[0].resolve()), err_buf.getvalue())
            # Restore world for downstream checks
            if not (srv / "my_custom_world").exists():
                real_replace(rb_dirs[0] / "my_custom_world", srv / "my_custom_world")
            backup_manager.safe_rmtree(rb_dirs[0])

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
                    "backups_dir": str(Path(tmp) / "bkp"), "mc_port": 26567,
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

            iso_state = base / "iso_localappdata"
            iso_home = base / "iso_home"
            iso_state.mkdir(parents=True)
            iso_home.mkdir(parents=True)
            env = os.environ.copy()
            env["LOCALAPPDATA"] = str(iso_state)
            env["USERPROFILE"] = str(iso_home)
            env["HOME"] = str(iso_home)
            env["MC_BASE_STATE_DIR"] = str(iso_state / "mc-host-manager")

            # Direct Python fast-path: no-arg help + bad command exit 1
            r_noarg = subprocess.run(["cmd.exe", "/c", str(bin_d / "mcserver.cmd")], capture_output=True, text=True, env=env, check=False)
            self.assertEqual(r_noarg.returncode, 0, r_noarg.stderr)
            self.assertIn("MCServer CLI", r_noarg.stdout)

            r_bad = subprocess.run(["cmd.exe", "/c", str(bin_d / "mcserver.cmd"), "not-a-real-cmd"], capture_output=True, text=True, env=env, check=False)
            self.assertEqual(r_bad.returncode, 1)

            # Fallback to PowerShell when python_path.txt is absent
            py_txt.unlink()
            r_fb = subprocess.run(["cmd.exe", "/c", str(bin_d / "mcserver.cmd"), "help"], capture_output=True, text=True, env=env, check=False)
            self.assertEqual(r_fb.returncode, 0, r_fb.stderr)
            self.assertIn("MCServer CLI", r_fb.stdout)

    def test_java_args_splitting_windows_and_linux(self):
        from utils.server_controller import ServerController

        # Standard JVM arguments
        self.assertEqual(
            ServerController._split_java_args("-Xms2G -Xmx4G -XX:+UseG1GC", system="Windows"),
            ["-Xms2G", "-Xmx4G", "-XX:+UseG1GC"],
        )
        # Windows paths containing backslashes (must NOT be eaten as POSIX escapes)
        self.assertEqual(
            ServerController._split_java_args(r"-Djava.io.tmpdir=C:\Users\Alice\Temp -Xmx4G", system="Windows"),
            [r"-Djava.io.tmpdir=C:\Users\Alice\Temp", "-Xmx4G"],
        )
        # Paths containing spaces and quoted JVM arguments
        self.assertEqual(
            ServerController._split_java_args(
                r'-Djava.io.tmpdir="C:\Program Files\My App\tmp" "-Djava.library.path=C:\Users\Shivam Mahto\libs" -Duser=O\'Brien',
                system="Windows",
            ),
            [
                r"-Djava.io.tmpdir=C:\Program Files\My App\tmp",
                r"-Djava.library.path=C:\Users\Shivam Mahto\libs",
                r"-Duser=O\'Brien",
            ],
        )
        # Escaped quote and doubled backslash before closing quote
        self.assertEqual(
            ServerController._split_java_args(r'-Ddir="C:\My Dir\\" -Dmsg="hello \"world\"" -Dempty=""', system="Windows"),
            ["-Ddir=C:\\My Dir\\", '-Dmsg=hello "world"', "-Dempty="],
        )
        # Single quote in Windows path is literal (not a quote delimiter)
        self.assertEqual(
            ServerController._split_java_args(r"-Dhome=C:\Users\O'Brien\mc -Xmx2G", system="Windows"),
            [r"-Dhome=C:\Users\O'Brien\mc", "-Xmx2G"],
        )
        # Empty/whitespace input
        self.assertEqual(ServerController._split_java_args("   ", system="Windows"), [])
        self.assertEqual(ServerController._split_java_args("", system="Linux"), [])
        # Linux POSIX behavior preserved (single quotes + backslash escapes)
        self.assertEqual(
            ServerController._split_java_args("-Xms2G -Dname='my server' -Dpath=/opt/mc\\ srv", system="Linux"),
            ["-Xms2G", "-Dname=my server", "-Dpath=/opt/mc srv"],
        )
        # Linux unbalanced quote falls back to .split()
        self.assertEqual(
            ServerController._split_java_args('-Xms2G -Dbad="unclosed', system="Linux"),
            ["-Xms2G", '-Dbad="unclosed'],
        )

    @unittest.skipUnless(os.name == "nt", "Windows 8.3 short-path matching test")
    def test_windows_short_long_path_cross_profile_match(self):
        from utils import cluster_state as cs, process_guard as pg

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            s1 = root / "servers" / "smp-one"
            s2 = root / "servers" / "smp-two"
            s1.mkdir(parents=True)
            s2.mkdir(parents=True)
            with mock.patch.dict(os.environ, {"MC_BASE_STATE_DIR": str(root / "state")}):
                (cs.get_cluster_state_dir("smp-one") / "cluster_config.json").write_text(
                    json.dumps({"server_dir": str(s1)}), encoding="utf-8"
                )
                (cs.get_cluster_state_dir("smp-two") / "cluster_config.json").write_text(
                    json.dumps({"server_dir": str(s2)}), encoding="utf-8"
                )
                others = pg._other_profile_server_strs(str(s1.resolve()).lower())
                cmd2_short = f'java -Xmx4G -jar "{s2 / "server.jar"}" nogui'.lower()
                cmd2_long = f'java -Xmx4G -jar "{s2.resolve() / "server.jar"}" nogui'.lower()
                self.assertTrue(pg._matches_other_profile(cmd2_short, others))
                self.assertTrue(pg._matches_other_profile(cmd2_long, others))

    def test_windows_path_validation_blocks_ads_reserved_and_bad_segments(self):
        from utils import backup_manager as bm, sync_manifest as sm

        bad_segments = ["dir ", "dir.", "foo:bar.toml", "bad?.toml", "a*b", "a<b", "a>b", "a|b", 'a"b', "CON", "CON.txt", "nul", "COM1.dat", "LPT9"]
        for seg in bad_segments:
            with self.assertRaises(ValueError, msg=f"Should reject segment {seg!r}"):
                sm._validate_windows_segment(seg, seg)
        # Normal segments pass cleanly
        for ok_seg in ("world", "level.dat", "my-mod_1.2.jar", "console.toml", "config"):
            sm._validate_windows_segment(ok_seg, ok_seg)

        if os.name == "nt":
            bad_paths = [
                "world /level.dat",
                "world./level.dat",
                "config/foo:bar.toml",
                "world/CON.txt",
                "config/NUL",
                "config/bad?.toml",
            ]
            for bp in bad_paths:
                with self.assertRaises(ValueError, msg=f"sync_manifest should reject {bp!r}"):
                    sm.validate_rel_posix(bp)
                with self.assertRaises(ValueError, msg=f"backup_manager should reject {bp!r}"):
                    bm._validate_rel_posix(bp)
            with self.assertRaises(ValueError):
                sm._validate_dir_rel_posix("world /sub")
            with self.assertRaises(ValueError):
                sm._validate_dir_rel_posix("config/COM1")
            self.assertEqual(sm.validate_rel_posix("world/level.dat"), Path("world/level.dat"))
            self.assertEqual(bm._validate_rel_posix("config/mod.toml"), Path("config/mod.toml"))

    @unittest.skipUnless(os.name == "nt", "NTFS case-only hop recovery test")
    def test_rollback_hop_exists_prunes_empty_renamed_case_parent(self):
        from utils import sync_manifest as sm

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "srv"
            rb = Path(tmp) / "rb"
            (root / "config" / "moda").mkdir(parents=True)
            hop = rb / ".rename_hop" / "Config" / "ModA" / "cfg.toml"
            hop.parent.mkdir(parents=True)
            hop.write_text("cfg = 1\n", encoding="utf-8")

            errs = sm._rollback_sync_paths(
                root,
                rb,
                [],
                [],
                rename_pairs=[(Path("Config/ModA/cfg.toml"), Path("config/moda/cfg.toml"))],
            )
            self.assertEqual(errs, [])
            self.assertEqual([p.name for p in root.iterdir()], ["Config"])
            self.assertEqual([p.name for p in (root / "Config").iterdir()], ["ModA"])
            self.assertTrue((root / "Config" / "ModA" / "cfg.toml").is_file())

    def test_s3_multipart_init_complete_retries_bad_size_and_azure_delete_retry(self):
        from utils import cloud_sync, s3_client

        cfg = {
            "cloud_s3_endpoint": "https://s3.us-west-004.backblazeb2.com",
            "cloud_s3_bucket": "pmw-test",
            "cloud_s3_access_key": "AK",
            "cloud_s3_secret_key": "SK",
        }

        class _FakeResp:
            def __init__(self, status_code, content=b"", text="", headers=None):
                self.status_code = status_code
                self.content = content
                self.text = text
                self.headers = headers or {}

        # 1. list_objects survives malformed <Size>
        bad_size_xml = (
            b"<ListBucketResult><IsTruncated>false</IsTruncated>"
            b"<Contents><Key>objects/abc</Key><Size>not-a-num</Size></Contents>"
            b"</ListBucketResult>"
        )
        sess_list = mock.Mock()
        sess_list.get.return_value = _FakeResp(200, content=bad_size_xml)
        listed = s3_client.list_objects(sess_list, cfg, prefix="objects/")
        self.assertEqual(listed["objects/abc"]["size"], -1)

        # 2. Multipart init & complete retry transient 503 cleanly
        init_calls = []
        comp_calls = []

        def fake_post(url, **_kwargs):
            if "uploads=" in url:
                init_calls.append(url)
                if len(init_calls) == 1:
                    return _FakeResp(503, text="busy")
                return _FakeResp(200, content=b"<InitiateMultipartUploadResult><UploadId>up-1</UploadId></InitiateMultipartUploadResult>")
            comp_calls.append(url)
            if len(comp_calls) == 1:
                return _FakeResp(503, text="busy")
            return _FakeResp(200, content=b"<CompleteMultipartUploadResult/>")

        sess_up = mock.Mock()
        sess_up.post.side_effect = fake_post
        sess_up.put.return_value = _FakeResp(200, headers={"ETag": '"etag1"'})

        with tempfile.TemporaryDirectory() as tmp:
            big_file = Path(tmp) / "big.bin"
            big_file.write_bytes(b"X" * (s3_client.BLOCK_THRESHOLD_BYTES + 1024))
            with mock.patch("utils.s3_client.time.sleep", return_value=None):
                s3_client.upload_file(sess_up, cfg, "objects/big", big_file, big_file.stat().st_size)
        self.assertEqual(len(init_calls), 2)
        self.assertEqual(len(comp_calls), 2)

        # 3. Azure _delete_blob retries transient 503 cleanly
        sess_az = mock.Mock()
        sess_az.delete.side_effect = [_FakeResp(503, text="busy"), _FakeResp(202)]
        with mock.patch.object(cloud_sync, "_http_session", return_value=sess_az), \
             mock.patch("utils.cloud_sync.time.sleep", return_value=None):
            cloud_sync._delete_blob("https://acct.blob.core.windows.net/c?sv=1", "objects/deadbeef")
        self.assertEqual(sess_az.delete.call_count, 2)

    def test_start_bat_utf8_percent_escape_and_relay_port_validation(self):
        import setup_wizard
        from utils import providers_win

        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp) / "srv"
            with mock.patch("setup_wizard.platform.system", return_value="Windows"):
                setup_wizard._ensure_launch_script(srv, "café_100%_srv.jar", "2G", "4G")
            bat_txt = (srv / "start.bat").read_text(encoding="utf-8")
            self.assertIn("chcp 65001 >nul", bat_txt)
            self.assertIn('"café_100%%_srv.jar"', bat_txt)

            key_file = Path(tmp) / "id_ed25519"
            key_file.write_text("KEY", encoding="utf-8")
            pm = providers_win.WindowsProviderManager()
            base_cfg = {"providers": {"relay_ssh": {"host": "relay.example", "key_path": str(key_file)}}}
            ok_bad_mc, msg_bad_mc = pm.start_relay({**base_cfg, "mc_port": "not-a-port"})
            self.assertFalse(ok_bad_mc)
            self.assertIn("mc_port", msg_bad_mc)
            ok_bad_rp, msg_bad_rp = pm.start_relay({"mc_port": 25565, "providers": {"relay_ssh": {"host": "relay.example", "key_path": str(key_file), "remote_port": 70000}}})
            self.assertFalse(ok_bad_rp)
            self.assertIn("remote_port", msg_bad_rp)

    def test_cli_status_reads_providers_key_for_live_playit(self):
        import mc_cli
        from utils import cli_status

        cfg = {"providers": {"playit_address": "old.tun.ply.gg"}}
        with mock.patch.object(mc_cli, "has_systemd_playit", return_value=False), \
             mock.patch.object(mc_cli, "_agent_alive", return_value=True), \
             mock.patch.object(
                 mc_cli,
                 "_local_get",
                 return_value=(200, {"ok": True, "providers": {"playit_running": True, "playit_address": "live.tun.ply.gg"}}),
             ):
            running, addr = cli_status._get_playit_live_status(cfg)
        self.assertTrue(running)
        self.assertEqual(addr, "live.tun.ply.gg")

    def test_encrypted_endpoint_bare_ipv6_and_tui_wide_chars(self):
        from utils import cli_pairing, tui

        self.assertTrue(cli_pairing._is_encrypted_endpoint("fd7a:115c:a1e0::1"))
        self.assertTrue(cli_pairing._is_encrypted_endpoint("[fd7a:115c:a1e0::1]:7842"))
        self.assertTrue(cli_pairing._is_encrypted_endpoint("100.72.65.38:7842"))
        self.assertTrue(cli_pairing._is_encrypted_endpoint("my-host.ts.net:7842"))
        self.assertFalse(cli_pairing._is_encrypted_endpoint("192.168.1.50:7842"))

        self.assertEqual(tui._visible_len("\x1b[32m日本語\x1b[0m"), 6)
        clipped, width = tui._fit_line_for_box("日本語テスト", 6)
        self.assertLessEqual(width, 6)
        self.assertTrue(clipped.endswith(("…", ".")))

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
        with tempfile.TemporaryDirectory() as tmp_state, \
             mock.patch.dict(os.environ, {"MC_BASE_STATE_DIR": tmp_state}):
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
        from utils import cli_lifecycle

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

        with tempfile.TemporaryDirectory() as tmp_state, \
             mock.patch.dict(os.environ, {"MC_BASE_STATE_DIR": tmp_state}):
            with mock.patch.object(mc_cli, "find_profile", return_value={"profile": "darkeeidea-smp"}):
                built_cmd, _ = mc_cli._build_console_child_cmd(cfg)
            self.assertIn("--server", built_cmd)
            self.assertIn("--inline", built_cmd)
            self.assertIn("--pause-on-stop", built_cmd)

            with mock.patch.object(mc_cli, "is_console_allowed", return_value=True), \
                 mock.patch.object(mc_cli, "_agent_alive", return_value=True), \
                 mock.patch.object(mc_cli, "_local_get", return_value=(200, {"running": True, "logs": ["Done!"]})), \
                 mock.patch.object(cli_lifecycle, "_build_console_child_cmd", return_value=(built_cmd, dict(os.environ))), \
                 mock.patch.object(cli_lifecycle, "_is_windows", return_value=False), \
                 mock.patch.object(mc_cli.shutil, "which", side_effect=lambda b: "/usr/bin/ptyxis" if b == "ptyxis" else None), \
                 mock.patch.object(mc_cli.subprocess, "Popen", side_effect=fake_popen), \
                 mock.patch.object(mc_cli.time, "sleep", return_value=None), \
                 mock.patch("sys.stdout", new_callable=io.StringIO) as buf:
                rc = mc_cli.cmd_win_console(cfg, force_window=True)

            self.assertEqual(rc, 0)
            self.assertIn("Opened Minecraft console in a new window", buf.getvalue())
            self.assertEqual(len(launched), 1)
            self.assertEqual(launched[0][:5], ["/usr/bin/ptyxis", "--new-window", "-T", "Minecraft Console (darkeeidea-smp)", "--"])
            self.assertEqual(launched[0][5:], built_cmd)

            # Fallback inline when no GUI terminal emulator exists
            with mock.patch.object(mc_cli, "is_console_allowed", return_value=True), \
                 mock.patch.object(mc_cli, "_agent_alive", return_value=True), \
                 mock.patch.object(mc_cli, "_local_get", return_value=(200, {"running": True, "logs": ["Server ready"]})), \
                 mock.patch.object(cli_lifecycle, "_build_console_child_cmd", return_value=(built_cmd, dict(os.environ))), \
                 mock.patch.object(cli_lifecycle, "_is_windows", return_value=False), \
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

    def test_backup_restore_adversarial_and_agent_endpoints(self):
        import json
        import socket
        import subprocess
        import tarfile
        import time
        import requests
        import mc_cli
        from utils import backup_manager
        from utils.cluster_state import save_cluster_config, save_ownership

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            st = root / "state"
            srv = root / "srv"
            bkp = root / "backups"
            (srv / "world" / "nested dir").mkdir(parents=True)
            (srv / "world" / "level.dat").write_bytes(b"INIT_LVL")
            (srv / "world" / "nested dir" / "spécial 🔥.dat").write_bytes(b"UNICODE_DATA")
            (srv / ".hidden-cfg").write_text("hidden=1\n", encoding="utf-8")

            # 1. Corrupt newer Full archive -> _find_latest_verified_full falls back to older verified Full
            res_full1 = backup_manager.create_smart_backup(srv, bkp, mode="all", keep=5)
            full1 = res_full1["archive"]
            time.sleep(0.02)
            (srv / "world" / "level.dat").write_bytes(b"BEFORE_CORRUPT_FULL2")
            res_full2 = backup_manager.create_smart_backup(srv, bkp, mode="all", keep=5)
            full2 = res_full2["archive"]
            Path(f"{full2}.sha256").write_text("f" * 64 + f"  {full2.name}\n", encoding="utf-8")
            picked_base = backup_manager._find_latest_verified_full(bkp)
            self.assertIsNotNone(picked_base)
            self.assertEqual(picked_base.resolve(), full1.resolve())

            # 2. Diff with unicode/spaces/dotfile changes AND nested dir deletion + restore_backup() wrapper
            (srv / "world" / "nested dir" / "spécial 🔥.dat").unlink()
            (srv / ".hidden-cfg").write_text("hidden=2_edited\n", encoding="utf-8")
            (srv / "world" / "extra spaces file.dat").write_bytes(b"SPACES_OK")
            diff_res = backup_manager.create_smart_backup(srv, bkp, mode="diff", keep=5)
            self.assertEqual(diff_res["kind"], "diff")
            self.assertEqual(diff_res["base_archive"], full1.name)
            diff_arc = diff_res["archive"]

            # Corrupt server state and verify restore_backup() wrapper restores exact diff state & prunes empty nested dir
            (srv / "world" / "level.dat").write_bytes(b"DESTROYED_LVL")
            (srv / ".hidden-cfg").write_text("broken", encoding="utf-8")
            (srv / "world" / "extra spaces file.dat").unlink()
            (srv / "world" / "nested dir").mkdir(parents=True, exist_ok=True)
            (srv / "world" / "nested dir" / "spécial 🔥.dat").write_bytes(b"SHOULD_BE_DELETED")
            self.assertTrue(backup_manager.restore_backup(diff_arc, srv))
            self.assertEqual((srv / ".hidden-cfg").read_text(encoding="utf-8"), "hidden=2_edited\n")
            self.assertEqual((srv / "world" / "extra spaces file.dat").read_bytes(), b"SPACES_OK")
            self.assertFalse((srv / "world" / "nested dir").exists())
            self.assertEqual((srv / "world" / "level.dat").read_bytes(), b"BEFORE_CORRUPT_FULL2")

            # 3. Adversarial diff archives: traversal in tar, symlink in tar, traversal in manifest, hash mismatch inside diff
            def _make_forged_diff(fname: str, meta: dict, members: list[tuple[str, bytes]], *, symlink_target: str = "") -> Path:
                out_p = bkp / fname
                m_bytes = json.dumps(meta).encode("utf-8")
                with tarfile.open(out_p, "w:gz") as tf:
                    ti_m = tarfile.TarInfo("./.mc-diff-manifest.json")
                    ti_m.size = len(m_bytes)
                    tf.addfile(ti_m, io.BytesIO(m_bytes))
                    for aname, payload in members:
                        ti = tarfile.TarInfo(aname)
                        ti.size = len(payload)
                        tf.addfile(ti, io.BytesIO(payload))
                    if symlink_target:
                        ti_s = tarfile.TarInfo("./evil_link")
                        ti_s.type = tarfile.SYMTYPE
                        ti_s.linkname = symlink_target
                        tf.addfile(ti_s)
                Path(f"{out_p}.sha256").write_text(f"{backup_manager.sha256_file(out_p)}  {out_p.name}\n", encoding="utf-8")
                return out_p

            base_sha = backup_manager.sha256_file(full1)
            # 3a. Traversal member in tar
            bad_trav = _make_forged_diff(
                "diff-backup-trav.tar.gz",
                {"type": "diff_backup", "base_archive": full1.name, "base_sha256": base_sha, "changed_files": {}, "deleted_files": []},
                [("../outside.txt", b"pwn")],
            )
            ok_t, _ = backup_manager.restore_tar_backup(bad_trav, srv)
            self.assertFalse(ok_t)
            self.assertFalse((root / "outside.txt").exists())

            # 3b. Symlink inside diff tar
            bad_sym = _make_forged_diff(
                "diff-backup-sym.tar.gz",
                {"type": "diff_backup", "base_archive": full1.name, "base_sha256": base_sha, "changed_files": {}, "deleted_files": []},
                [],
                symlink_target="/etc/passwd",
            )
            ok_s, _ = backup_manager.restore_tar_backup(bad_sym, srv)
            self.assertFalse(ok_s)

            # 3c. Manifest inner file hash mismatch (outer .sha256 valid, inner file tampered)
            bad_inner = _make_forged_diff(
                "diff-backup-innerbad.tar.gz",
                {"type": "diff_backup", "base_archive": full1.name, "base_sha256": base_sha, "changed_files": {"world/level.dat": "a" * 64}, "deleted_files": []},
                [("./world/level.dat", b"TAMPERED")],
            )
            ok_i, msg_i = backup_manager.restore_tar_backup(bad_inner, srv)
            self.assertFalse(ok_i)
            self.assertIn("hash mismatch", msg_i.lower())
            self.assertEqual((srv / "world" / "level.dat").read_bytes(), b"BEFORE_CORRUPT_FULL2")

            # 3d. Base SHA-256 mismatch (diff points to base with wrong expected hash)
            bad_basesha = _make_forged_diff(
                "diff-backup-basesha.tar.gz",
                {"type": "diff_backup", "base_archive": full1.name, "base_sha256": "b" * 64, "changed_files": {}, "deleted_files": []},
                [],
            )
            ok_bs, msg_bs = backup_manager.restore_tar_backup(bad_basesha, srv)
            self.assertFalse(ok_bs)
            self.assertIn("mismatch", msg_bs.lower())

            # Clean corrupt/forged archives so list_tar_backups stays predictable for CLI checks
            for junk in (full2, bad_trav, bad_sym, bad_inner, bad_basesha):
                junk.unlink(missing_ok=True)
                Path(f"{junk}.sha256").unlink(missing_ok=True)

            # 4. Interactive `mcserver restore` list, cancel, invalid choice, non-TTY usage exit 2, and aliases (`--all`, `full`)
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st), "MCSERVER_PLAIN_UI": "1"}):
                save_cluster_config({
                    "enabled": False,
                    "node_id": "test-node",
                    "node_name": "TestNode",
                    "server_dir": str(srv),
                    "backups_dir": str(bkp),
                    "server_jar": "server.jar",
                    "mc_port": 39992,
                    "backup_retention": 10,
                })
                with mock.patch("sys.stdin.isatty", return_value=False), \
                     mock.patch("sys.stderr", io.StringIO()):
                    self.assertEqual(mc_cli.main(["restore"]), 2)
                    self.assertEqual(mc_cli.main(["backup", "all", "extra"]), 2)
                    self.assertEqual(mc_cli.main(["backup", "--all"]), 0)

                with mock.patch("sys.stdin", io.StringIO("\n")), \
                     mock.patch("sys.stdin.isatty", return_value=True), \
                     mock.patch("sys.stdout", new_callable=io.StringIO) as buf_list:
                    self.assertEqual(mc_cli.main(["restore"]), 0)
                list_txt = buf_list.getvalue()
                self.assertIn("[Diff]", list_txt)
                self.assertIn(f"base={full1.name}", list_txt)
                self.assertIn("[Full]", list_txt)

                with mock.patch("sys.stdin", io.StringIO("999\n")), \
                     mock.patch("sys.stdin.isatty", return_value=True), \
                     mock.patch("sys.stdout", io.StringIO()), \
                     mock.patch("sys.stderr", io.StringIO()):
                    self.assertEqual(mc_cli.main(["restore"]), 1)

            # 5. Live mc_agent.py HTTP `/v1/local/backup` endpoint (`unchanged`, `diff`, `all`, and `409` when running)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                ag_port = s.getsockname()[1]
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_mc:
                s_mc.bind(("127.0.0.1", 0))
                mc_port = s_mc.getsockname()[1]

            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st)}):
                save_cluster_config({
                    "enabled": False,
                    "node_id": "test-node",
                    "node_name": "TestNode",
                    "server_dir": str(srv),
                    "backups_dir": str(bkp),
                    "server_jar": "server.jar",
                    "mc_port": mc_port,
                    "agent_port": ag_port,
                    "backup_retention": 10,
                })
                save_ownership({"cluster_id": "my-smp", "epoch": 1, "owner_id": "test-node", "mc_state": "stopped", "transfer_state": "idle"})

            repo = REPO_ROOT
            ag_env = os.environ.copy()
            ag_env["MC_CLUSTER_STATE_DIR"] = str(st)
            ag_env["MC_AGENT_PORT"] = str(ag_port)
            ag_env["PYTHONPATH"] = str(repo)
            proc = subprocess.Popen(
                [sys.executable, str(repo / "mc_agent.py")],
                cwd=str(repo),
                env=ag_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                from utils.cluster_state import LOCAL_TOKEN_HEADER, get_or_create_local_token
                with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st)}):
                    local_hdrs = {LOCAL_TOKEN_HEADER: get_or_create_local_token()}
                base_url = f"http://127.0.0.1:{ag_port}"
                ping_deadline = time.monotonic() + 12.0
                ping_ok = False
                while time.monotonic() < ping_deadline:
                    try:
                        if requests.get(f"{base_url}/v1/cluster/ping", timeout=0.5).status_code == 200:
                            ping_ok = True
                            break
                    except Exception:
                        pass
                    time.sleep(0.1)
                self.assertTrue(ping_ok, f"Agent failed to start on port {ag_port}")

                r_unch = requests.post(f"{base_url}/v1/local/backup", json={"mode": "diff"}, headers=local_hdrs, timeout=10)
                self.assertEqual(r_unch.status_code, 200)
                self.assertEqual(r_unch.json()["kind"], "unchanged")

                (srv / "world" / "agent_edit.txt").write_text("from agent test\n", encoding="utf-8")
                r_diff = requests.post(f"{base_url}/v1/local/backup", json={"mode": "diff"}, headers=local_hdrs, timeout=10)
                self.assertEqual(r_diff.status_code, 200)
                self.assertEqual(r_diff.json()["kind"], "diff")
                self.assertTrue(r_diff.json()["name"].startswith("diff-backup-"))

                r_all = requests.post(f"{base_url}/v1/local/backup", json={"mode": "all"}, headers=local_hdrs, timeout=10)
                self.assertEqual(r_all.status_code, 200)
                self.assertEqual(r_all.json()["kind"], "full")
                self.assertTrue(r_all.json()["name"].startswith("minecraft-server-"))

                # Simulate listening MC port -> /v1/local/backup must refuse with 409
                srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv_sock.bind(("127.0.0.1", mc_port))
                srv_sock.listen(1)
                try:
                    r_busy = requests.post(f"{base_url}/v1/local/backup", json={"mode": "diff"}, headers=local_hdrs, timeout=5)
                    self.assertEqual(r_busy.status_code, 409)
                finally:
                    srv_sock.close()
            finally:
                try:
                    requests.post(f"http://127.0.0.1:{ag_port}/v1/local/agent-shutdown", json={}, headers=local_hdrs, timeout=2)
                except Exception:
                    pass
                proc.wait(timeout=5)

    def test_tailscale_utf8_subprocess_and_off_syncs_stuck_cloud_state(self):
        import json
        import mc_cli
        from utils import providers_win

        # 1. Tailscale subprocess invocation MUST pass encoding='utf-8', errors='replace' so Windows cp1252 never crashes
        seen_kwargs = []

        def fake_ts_run(_cmd, **kwargs):
            seen_kwargs.append(kwargs)
            r = mock.Mock()
            r.returncode = 0
            r.stdout = json.dumps({
                "BackendState": "Running",
                "TailscaleIPs": ["100.105.88.41"],
                "Peer": {"p1": {"HostName": "shivam-\u201d-fedora", "TailscaleIPs": ["100.72.65.38"], "Online": True}},
            })
            return r

        with mock.patch.object(providers_win, "find_tailscale_exe", return_value="tailscale.exe"), \
             mock.patch.object(providers_win.subprocess, "run", side_effect=fake_ts_run):
            info = providers_win.collect_tailscale_info(max_age_s=0)
        self.assertTrue(info["connected"])
        self.assertEqual(info["ipv4"], "100.105.88.41")
        self.assertEqual(seen_kwargs[0].get("encoding"), "utf-8")
        self.assertEqual(seen_kwargs[0].get("errors"), "replace")

        # 2. `mcserver stop` when MC already crashed/stopped locally MUST still release/sync Cloud if stuck running/dirty for self
        cfg = {
            "enabled": True,
            "node_id": "samyank-win11",
            "node_name": "Samyank",
            "cloud_coordinator_url": "https://w.example",
            "cloud_blob_sas_url": "https://b.example/c?sig=1",
            "cluster_secret": "e" * 64,
        }
        with mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")), \
             mock.patch.object(mc_cli, "_local_get", return_value=(200, {"managed_running": False, "runtime": {"running": False}})), \
             mock.patch.object(mc_cli, "_local_post", return_value=(200, {"ok": True})), \
             mock.patch.object(mc_cli, "_stop_systemd_playit_if_needed", return_value=True), \
             mock.patch.object(mc_cli, "ui_is_live", return_value=False), \
             mock.patch.object(mc_cli, "cloud_configured", return_value=True), \
             mock.patch.object(mc_cli, "fetch_cloud_state", return_value=(True, "OK", {"owner_id": "samyank-win11", "mc_state": "running", "sync_state": "dirty"})), \
             mock.patch.object(mc_cli, "cmd_post_stop", return_value=0) as mock_post, \
             mock.patch("sys.stdout", io.StringIO()):
            rc = mc_cli.cmd_win_off(cfg)
        self.assertEqual(rc, 0)
        mock_post.assert_called_once_with(cfg)

    def test_refuse_empty_cloud_push_and_rollback_failed_start_lock(self):
        import mc_cli
        from utils import cloud_sync

        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp) / "srv"
            srv.mkdir()
            cfg = {
                "enabled": True,
                "node_id": "samyank-win11",
                "node_name": "Samyank",
                "server_dir": str(srv),
                "backups_dir": str(Path(tmp) / "backups"),
                "server_jar": "fabric-server-launch.jar",
                "cloud_coordinator_url": "https://w.example",
                "cloud_blob_sas_url": "https://b.example/c?sig=1",
                "cluster_secret": "e" * 64,
            }
            # 1a. Empty directory refused
            ok0, msg0, _ = cloud_sync.push_server_to_cloud(cfg)
            self.assertFalse(ok0)
            self.assertIn("empty", msg0.lower())

            # 1b. Incomplete directory (e.g. only eula.txt, missing jar and level.dat) refused
            (srv / "eula.txt").write_text("eula=true\n", encoding="utf-8")
            ok1, msg1, _ = cloud_sync.push_server_to_cloud(cfg)
            self.assertFalse(ok1)
            self.assertIn("incomplete", msg1.lower())

            # 1c. Missing world/level.dat even WITH server_jar present MUST fail if previous snapshot had a world
            (srv / "fabric-server-launch.jar").write_bytes(b"JAR")
            with mock.patch.object(
                cloud_sync,
                "fetch_cloud_state",
                return_value=(True, "ok", {"epoch": 3, "manifest_sha256": "a" * 64}),
            ):
                ok_nw, msg_nw, _ = cloud_sync.push_server_to_cloud(cfg)
            self.assertFalse(ok_nw)
            self.assertIn("without world data", msg_nw.lower())

            # 2. cmd_win_on rolls back Cloud 'running' lock via abort_cloud_start when /v1/local/start fails
            with mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")), \
                 mock.patch.object(mc_cli, "_local_get", return_value=(500, {})), \
                 mock.patch.object(mc_cli, "cmd_pre_start", return_value=0), \
                 mock.patch.object(mc_cli, "ui_is_live", return_value=False), \
                 mock.patch.object(mc_cli, "_local_post", return_value=(500, {"ok": False, "msg": "Error: Unable to access jarfile fabric-server-launch.jar"})), \
                 mock.patch.object(mc_cli, "cloud_configured", return_value=True), \
                 mock.patch.object(
                     mc_cli,
                     "abort_cloud_start",
                     return_value=(True, "ok", {"epoch": 4, "owner_id": "other-host", "owner_name": "Other", "mc_state": "stopped", "sync_state": "synced", "manifest_sha256": "b" * 64}),
                 ) as mock_abort, \
                 mock.patch("sys.stdout", io.StringIO()), \
                 mock.patch("sys.stderr", io.StringIO()):
                rc = mc_cli.cmd_win_on(cfg, ["local"])
            self.assertEqual(rc, 1)
            mock_abort.assert_called_once_with(cfg)

            # 2b. abort_cloud_start falls back to mark_cloud_stopped on 404 from older workers
            with mock.patch.object(cloud_sync, "_do_request", return_value=(False, 404, {})), \
                 mock.patch.object(cloud_sync, "mark_cloud_stopped", return_value=(True, "fallback", {})) as mock_fb:
                ok_fb, msg_fb, _ = cloud_sync.abort_cloud_start(cfg)
            self.assertTrue(ok_fb)
            self.assertEqual(msg_fb, "fallback")
            mock_fb.assert_called_once_with(cfg)

    def test_active_operation_lease_prevents_race_and_shows_in_status(self):
        import os as _os
        import time
        import mc_cli
        from utils import cloud_sync, cluster_api, tui

        with tempfile.TemporaryDirectory() as tmp:
            st = Path(tmp) / "state"
            st.mkdir()

            # 1. set_active_operation tracks operation + auto-expires cleanly when TTL passes
            op = cluster_api.set_active_operation(st, state="pulling_cloud", detail="Cloud Download (Shivam)", ttl_s=120)
            self.assertEqual(op["state"], "pulling_cloud")
            self.assertEqual(cluster_api.get_active_operation(st)["state"], "pulling_cloud")

            with cluster_api._active_ops_lock:
                key = str(st.resolve())
                cluster_api._active_ops[key]["expires_at"] = time.time() - 1.0
            self.assertEqual(cluster_api.get_active_operation(st)["state"], "idle")

            # 2. Online peer reporting `pulling_cloud` MUST block concurrent `cmd_pre_start` / `mcserver on`
            cfg = {
                "enabled": True,
                "node_id": "shivam-fedora",
                "node_name": "Shivam",
                "os": "linux",
                "server_dir": tmp,
                "backups_dir": str(Path(tmp) / "bkp"),
                "server_jar": "fabric-server-launch.jar",
                "cluster_id": "darkeeidea-smp",
                "mc_port": 25565,
                "voicechat_port": 24454,
                "peers": {"samyank-win11": {"name": "Samyank", "endpoints": ["100.105.88.41:7842"]}},
            }
            peer_busy = [(
                "samyank-win11",
                True,
                "OK",
                {
                    "_endpoint": "100.105.88.41:7842",
                    "runtime": {"running": False},
                    "ownership": {"owner_id": "samyank-win11", "epoch": 44},
                    "active_operation": {"state": "pulling_cloud", "detail": "Cloud Download (Shivam)", "elapsed_s": 568},
                },
            )]
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st)}), \
                 mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")), \
                 mock.patch.object(mc_cli, "query_peers_parallel", return_value=peer_busy), \
                 mock.patch("sys.stderr", new_callable=io.StringIO) as err_buf:
                rc = mc_cli.cmd_pre_start(cfg)
            self.assertEqual(rc, 1)
            self.assertIn("samyank-win11", err_buf.getvalue().lower())
            self.assertIn("pulling_cloud", err_buf.getvalue().lower())

            # 3. `cmd_win_on` always clears local operation back to `idle` even if `cmd_pre_start` fails
            op_calls = []
            with mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")), \
                 mock.patch.object(mc_cli, "_local_get", return_value=(500, {})), \
                 mock.patch.object(mc_cli, "_set_local_operation", side_effect=lambda _c, s, *a, **k: op_calls.append(s)), \
                 mock.patch.object(mc_cli, "cmd_pre_start", return_value=1), \
                 mock.patch.object(mc_cli, "release_cloud_reservation"):
                rc_on = mc_cli.cmd_win_on(cfg, ["local"])
            self.assertEqual(rc_on, 1)
            self.assertEqual(op_calls[0], "starting")
            self.assertEqual(op_calls[-1], "idle")

            # 4. reserve_cloud_start allows 404 (legacy worker) and blocks 409 (active peer lease)
            c_cfg = dict(cfg, cloud_coordinator_url="https://w.example", cloud_blob_sas_url="https://b.example/c?s=1", cluster_secret="f" * 64)
            with mock.patch.object(cloud_sync, "_do_request", return_value=(False, 404, {"ok": False})):
                ok404, _, _ = cloud_sync.reserve_cloud_start(c_cfg)
            self.assertTrue(ok404)
            with mock.patch.object(cloud_sync, "_do_request", return_value=(False, 409, {"ok": False, "msg": "Samyank is already pulling_cloud"})):
                ok409, msg409, _ = cloud_sync.reserve_cloud_start(c_cfg)
            self.assertFalse(ok409)
            self.assertIn("samyank", msg409.lower())

            # 5. print_status_box shows SYNCING/STARTING + elapsed AND Cloud Lease without box overflow
            own = {"owner_name": "Shivam", "owner_id": "shivam-fedora", "epoch": 45, "transfer_state": "idle", "last_backup_file": "b.tar.gz"}
            rt = {"running": False, "tcp_port_open": False, "udp_voicechat_open": False}
            cs = (True, "OK", {
                "owner_name": "Shivam", "epoch": 45, "mc_state": "stopped", "sync_state": "synced",
                "pending_start": {"node_id": "samyank-win11", "node_name": "Samyank", "phase": "pulling_cloud", "detail": "Cloud Download (Shivam)"},
            })
            with mock.patch("shutil.get_terminal_size", return_value=_os.terminal_size((98, 35))), \
                 mock.patch("sys.stdout", new_callable=io.StringIO) as buf_st:
                tui.print_status_box(cfg, own, rt, {"connected": True, "ipv4": "100.72.65.38"}, cs, peer_busy)
                plain_st = tui._ANSI_RE.sub("", buf_st.getvalue())
            st_lines = [ln for ln in plain_st.strip().splitlines() if ln]
            self.assertEqual(len({len(ln) for ln in st_lines}), 1)
            self.assertIn("SYNCING/STARTING (Cloud Download (Shivam), 9m 28s)", "".join(st_lines))
            self.assertIn("Cloud Lease:", plain_st)

    def test_fast_handover_safety_backup_and_off_operation_lease(self):
        import tarfile
        import mc_cli
        from utils import backup_manager

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv = root / "server"
            bkp = root / "backups"
            (srv / "world").mkdir(parents=True)
            (srv / "mods").mkdir(parents=True)
            (srv / "config").mkdir(parents=True)
            (srv / "world" / "level.dat").write_bytes(b"WORLD_V1")
            (srv / "mods" / "heavy-mod.jar").write_bytes(b"M" * 4096)
            (srv / "config" / "voicechat.toml").write_text("port=24454\n", encoding="utf-8")
            (srv / "server.properties").write_text("server-port=25565\n", encoding="utf-8")

            # 1. No full base yet + total > threshold => fast world+config delta (skips heavy mod jar!)
            res1 = backup_manager.create_handover_safety_backup(
                srv, bkp, keep=5, full_threshold_bytes=512
            )
            self.assertEqual(res1["kind"], "delta")
            arc1 = res1["archive"]
            self.assertIsNotNone(arc1)
            self.assertTrue(arc1.name.startswith(backup_manager.DELTA_BACKUP_PREFIX))
            with tarfile.open(arc1, "r:gz") as tf:
                names = {m.name.lstrip("./") for m in tf.getmembers()}
            self.assertIn("world/level.dat", names)
            self.assertIn("config/voicechat.toml", names)
            self.assertNotIn("mods/heavy-mod.jar", names)

            # Mutate world then verify restore_tar_backup restores world cleanly from handover delta
            (srv / "world" / "level.dat").write_bytes(b"WORLD_CORRUPTED")
            ok_r, msg_r = backup_manager.restore_tar_backup(arc1, srv)
            self.assertTrue(ok_r, msg_r)
            self.assertEqual((srv / "world" / "level.dat").read_bytes(), b"WORLD_V1")

            # 2. When Full baseline exists => creates fast diff backup on changed world only
            full_arc = backup_manager.create_verified_tar_backup(srv, bkp, keep=5)
            self.assertTrue(full_arc.is_file())
            (srv / "world" / "level.dat").write_bytes(b"WORLD_V2_MODIFIED")
            res2 = backup_manager.create_handover_safety_backup(srv, bkp, keep=5)
            self.assertEqual(res2["kind"], "diff")
            self.assertTrue(res2["archive"].name.startswith(backup_manager.DIFF_BACKUP_PREFIX))

            # 3. cmd_win_off broadcasts stopping -> pushing_cloud -> idle cleanly
            cfg = {
                "enabled": True,
                "cluster_id": "darkeeidea-smp",
                "mc_port": 26568,
                "node_id": "samyank-win11",
                "node_name": "Samyank",
                "server_dir": str(srv),
                "backups_dir": str(bkp),
                "server_jar": "fabric-server-launch.jar",
                "cloud_coordinator_url": "https://w.example",
                "cloud_blob_sas_url": "https://b.example/c?sig=1",
                "cluster_secret": "g" * 64,
            }
            op_seq = []
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(root / "state")}), \
                 mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")), \
                 mock.patch.object(mc_cli, "_local_get", return_value=(200, {"managed_running": True, "runtime": {"running": True}, "uptime_s": 50})), \
                 mock.patch.object(mc_cli, "_local_post", return_value=(200, {"ok": True})), \
                 mock.patch.object(mc_cli, "_set_local_operation", side_effect=lambda _c, s, *a, **k: op_seq.append(s)), \
                 mock.patch.object(mc_cli, "_stop_systemd_playit_if_needed", return_value=True), \
                 mock.patch.object(mc_cli, "cloud_configured", return_value=True), \
                 mock.patch.object(mc_cli, "mark_cloud_stopped", return_value=(True, "ok", {})), \
                 mock.patch.object(mc_cli, "push_server_to_cloud", return_value=(True, "ok", {"epoch": 50, "manifest_sha256": "abc"})), \
                 mock.patch.object(mc_cli, "ui_is_live", return_value=False), \
                 mock.patch("sys.stdout", new_callable=io.StringIO):
                rc_off = mc_cli.cmd_win_off(cfg, skip_backup_prompt=True)
            self.assertEqual(rc_off, 0)
            self.assertIn("stopping", op_seq)
            self.assertIn("pushing_cloud", op_seq)
            self.assertEqual(op_seq[-1], "idle")

    def test_sync_plan_and_apply_cache_hit_and_parallel_scale_benchmark(self):
        import time as _t
        from utils import sync_manifest

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            dst = root / "dst"
            (src / "mods").mkdir(parents=True)
            (src / "world").mkdir(parents=True)
            (dst / "mods").mkdir(parents=True)
            (dst / "world").mkdir(parents=True)

            # Create 1500 unchanged files + 3 updated files
            for i in range(1500):
                data = f"MOD_PAYLOAD_{i:04d}".encode("utf-8")
                (src / "mods" / f"mod_{i:04d}.jar").write_bytes(data)
                (dst / "mods" / f"mod_{i:04d}.jar").write_bytes(data)
            (src / "world" / "level.dat").write_bytes(b"WORLD_NEW_A")
            (src / "world" / "r.0.0.mca").write_bytes(b"CHUNK_NEW_B")
            (src / "server.properties").write_text("motd=new\n", encoding="utf-8")
            (dst / "world" / "level.dat").write_bytes(b"WORLD_OLD_A")
            (dst / "server.properties").write_text("motd=old\n", encoding="utf-8")

            m_src = sync_manifest.build_manifest(src)
            m_dst_old = sync_manifest.build_manifest(dst)

            # 1. With cached_manifest, compute_sync_plan hashes ONLY cache-miss candidates (never all 1500 cached mods!)
            hashed_files = []
            orig_sha = sync_manifest.sha256_file

            def _track_sha(p, *a, **kw):
                hashed_files.append(Path(p).name)
                return orig_sha(p, *a, **kw)

            with mock.patch.object(sync_manifest, "sha256_file", side_effect=_track_sha):
                plan = sync_manifest.compute_sync_plan(m_src, dst, cached_manifest=m_dst_old)

            self.assertEqual(len(plan["unchanged"]), 1500)
            self.assertEqual(len(plan["to_download"]), 3)
            self.assertLessEqual(len(hashed_files), 2, f"Expected near-zero hashes, saw {hashed_files}")

            # 2. Stage the 3 changed files and run apply_staged_sync -> hashes ONLY those 3 updated files, not 1500!
            tid = "xfer-scale-test"
            stage_root = sync_manifest.staging_dir_for(dst, tid)
            for item in plan["to_download"]:
                sync_manifest.write_staged_file_from_stream(
                    stage_root,
                    item["path"],
                    int(item["size"]),
                    str(item["sha256"]),
                    [(src / item["path"]).read_bytes()],
                )

            hashed_apply = []

            def _track_apply_sha(p, *a, **kw):
                hashed_apply.append(Path(p).name)
                return orig_sha(p, *a, **kw)

            t0 = _t.monotonic()
            with mock.patch.object(sync_manifest, "sha256_file", side_effect=_track_apply_sha):
                ok_a, msg_a = sync_manifest.apply_staged_sync(dst, tid, m_src, plan)
            dt = _t.monotonic() - t0
            self.assertTrue(ok_a, msg_a)
            self.assertLess(dt, 3.0)
            self.assertLessEqual(len(hashed_apply), 6)  # 3 pre-flight + 3 post-apply = 6 (NOT 3000!)
            self.assertEqual((dst / "world" / "level.dat").read_bytes(), b"WORLD_NEW_A")
            self.assertEqual((dst / "world" / "r.0.0.mca").read_bytes(), b"CHUNK_NEW_B")

    def test_kick_and_leave_respect_authoritative_cloud_owner(self):
        import mc_cli
        from utils.cluster_state import load_cluster_config, save_cluster_config, save_ownership

        with tempfile.TemporaryDirectory() as tmp:
            st = Path(tmp) / "state"
            srv = Path(tmp) / "srv"
            srv.mkdir()
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st)}), \
                 mock.patch("sys.stdout", io.StringIO()), \
                 mock.patch("sys.stderr", io.StringIO()):
                cfg = save_cluster_config({
                    "enabled": True, "cluster_id": "cloud-smp", "node_id": "n2", "node_name": "N2",
                    "cluster_secret": "h" * 64, "server_dir": str(srv),
                    "backups_dir": str(Path(tmp) / "bkp"), "mc_port": 26569,
                    "cloud_coordinator_url": "https://w.example",
                    "cloud_blob_sas_url": "https://b.example/c?sig=1",
                    "peers": {"n1": {"endpoints": ["127.0.0.1:1"]}, "n3": {"endpoints": ["127.0.0.1:2"]}},
                })
                # Local ownership stale as n2, but Cloud moved to n3 -> leave MUST succeed cleanly!
                save_ownership({
                    "cluster_id": "cloud-smp", "epoch": 2, "owner_id": "n2",
                    "owner_name": "N2", "mc_state": "stopped", "transfer_state": "idle",
                })
                with mock.patch.object(mc_cli, "fetch_cloud_state", return_value=(True, "OK", {"owner_id": "n3", "epoch": 3, "mc_state": "stopped", "sync_state": "synced"})), \
                     mock.patch.object(mc_cli, "_post_signed_to_peer", return_value=(True, "ok")), \
                     mock.patch.object(mc_cli, "remove_cloud_peer", return_value=(True, "ok", {})):
                    # Still cannot kick active Cloud owner n3 without --force
                    self.assertEqual(mc_cli.cmd_kick(cfg, "n3"), 1)
                    # Can leave cleanly because Cloud ownership already moved to n3 (and is synced)
                    self.assertEqual(mc_cli.cmd_leave(cfg), 0)
                    self.assertFalse(load_cluster_config()["enabled"])

    def test_auto_sync_watcher_defers_while_pushing_cloud_and_post_stop_holds_mutex(self):
        import mc_cli
        from utils import cluster_api
        from utils.cluster_state import save_cluster_config, save_ownership

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            st = root / "state"
            srv = root / "srv"
            (srv / "world").mkdir(parents=True)
            (srv / "world" / "level.dat").write_bytes(b"W1")
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st)}):
                cfg = save_cluster_config({
                    "enabled": True, "cluster_id": "off-race-smp", "node_id": "n1", "node_name": "N1",
                    "cluster_secret": "i" * 64, "server_dir": str(srv),
                    "backups_dir": str(root / "bkp"), "mc_port": 26570,
                    "cloud_coordinator_url": "https://w.example",
                    "cloud_blob_sas_url": "https://b.example/c?sig=1",
                    "auto_sync_offline_changes": True,
                })
                save_ownership({
                    "cluster_id": "off-race-smp", "epoch": 1, "owner_id": "n1", "owner_name": "N1",
                    "mc_state": "running", "transfer_state": "idle",
                })
                watcher = cluster_api.OfflineAutoSyncWatcher(mock.Mock(is_running=lambda: False))
                cluster_api.set_active_operation(st, state="pushing_cloud", detail="mcserver off uploading")
                try:
                    self.assertEqual(watcher.step(), "busy")
                finally:
                    cluster_api.set_active_operation(st, state="idle")

                # During cmd_post_stop push_server_to_cloud:
                # 1) _set_local_operation("pushing_cloud") causes watcher.step() -> "busy"
                # 2) Even if agent didn't see active_operation, holding cluster_mutex from another thread makes watcher.step() return "busy"!
                from utils import sync_manifest
                m0 = sync_manifest.build_manifest(srv)
                sync_manifest.save_manifest_cache(sync_manifest.manifest_stat_cache_path(cfg), m0)
                (srv / "world" / "level.dat").write_bytes(b"W2_DIRTY")
                save_ownership({
                    "cluster_id": "off-race-smp", "epoch": 1, "owner_id": "n1", "owner_name": "N1",
                    "mc_state": "stopped", "transfer_state": "idle", "last_manifest_sha256": m0["manifest_sha256"],
                })
                watcher._last_dirty_fp = sync_manifest.compute_local_stat_fingerprint(srv)

                def _fake_op(_cfg, state, detail="", ttl_s=1800):
                    cluster_api.set_active_operation(st, state=state, detail=detail, ttl_s=ttl_s)

                def _fake_push(_cfg, *, backup_file="", progress_cb=None):
                    self.assertEqual(watcher.step(), "busy")
                    return True, "ok", {"epoch": 2, "manifest_sha256": "abc123"}

                with mock.patch.object(mc_cli, "_set_local_operation", side_effect=_fake_op), \
                     mock.patch.object(mc_cli, "mark_cloud_stopped", return_value=(True, "ok", {})), \
                     mock.patch.object(mc_cli, "push_server_to_cloud", side_effect=_fake_push), \
                     mock.patch.object(mc_cli, "ui_is_live", return_value=False), \
                     mock.patch("sys.stdout", new_callable=io.StringIO):
                    self.assertEqual(mc_cli.cmd_post_stop(cfg), 0)
                self.assertEqual(cluster_api.get_active_operation(st)["state"], "idle")

    def test_status_shows_remote_active_host_joining_addresses_clearly(self):
        import os as _os
        import mc_cli
        from utils import tui

        cfg = {
            "enabled": True,
            "cluster_id": "darkeeidea-smp",
            "node_id": "shivam-fedora",
            "node_name": "Shivam",
            "os": "linux",
            "server_dir": "/tmp/srv",
            "backups_dir": "/tmp/bkp",
            "mc_port": 25565,
            "voicechat_port": 24454,
            "portable_cli": True,
            "providers": {"playit_address": "lr-mystical.tun.ply.gg"},
            "peers": {"samyank-win11": {"name": "SAMYANK", "tailscale_ip": "100.105.88.41"}},
        }
        own = {"owner_name": "Shivam", "owner_id": "shivam-fedora", "epoch": 48, "transfer_state": "idle"}
        rt = {"running": False, "tcp_port_open": False, "udp_voicechat_open": False}
        ts = {"connected": True, "ipv4": "100.72.65.38", "backend_state": "Running"}
        cs = (True, "OK", {"owner_id": "samyank-win11", "owner_name": "SAMYANK", "epoch": 50, "mc_state": "running", "sync_state": "dirty"})
        peer_live = [(
            "samyank-win11",
            True,
            "OK",
            {
                "_endpoint": "100.105.88.41:7842",
                "runtime": {"running": True, "udp_voicechat_open": True},
                "ownership": {
                    "owner_id": "samyank-win11",
                    "owner_name": "SAMYANK",
                    "epoch": 50,
                    "active_providers": ["tailscale"],
                    "joining_addresses": {
                        "tailscale": "100.105.88.41:25565",
                        "voicechat_tailscale": "100.105.88.41:24454 (UDP)",
                    },
                },
            },
        )]

        with mock.patch("shutil.get_terminal_size", return_value=_os.terminal_size((96, 35))), \
             mock.patch("sys.stdout", new_callable=io.StringIO) as buf_box:
            tui.print_status_box(cfg, own, rt, ts, cs, peer_live, playit_running=False, playit_address="lr-mystical.tun.ply.gg")
            plain = tui._ANSI_RE.sub("", buf_box.getvalue())
        lines = [ln for ln in plain.strip().splitlines() if ln]
        self.assertEqual(len({len(ln) for ln in lines}), 1)
        self.assertIn("Hosting Now:", plain)
        self.assertIn("100.105.88.41:25565", plain)
        self.assertIn("100.105.88.41:24454 (UDP)", plain)
        self.assertIn("Not active on host (Tailscale only)", plain)
        self.assertIn("Local Tailscale:", plain)

        with mock.patch.object(mc_cli, "load_ownership", return_value=own), \
             mock.patch.object(mc_cli, "inspect_minecraft_runtime", return_value=rt), \
             mock.patch.object(mc_cli, "collect_tailscale_info", return_value=ts), \
             mock.patch.object(mc_cli, "_get_playit_live_status", return_value=(False, "lr-mystical.tun.ply.gg")), \
             mock.patch.object(mc_cli, "cloud_configured", return_value=True), \
             mock.patch.object(mc_cli, "fetch_cloud_state", return_value=cs), \
             mock.patch.object(mc_cli, "query_peers_parallel", return_value=peer_live), \
             mock.patch.object(mc_cli, "ui_is_live", return_value=False), \
             mock.patch("sys.stdout", new_callable=io.StringIO) as buf_plain:
            self.assertEqual(mc_cli.cmd_status(cfg), 0)
            p_out = buf_plain.getvalue()
        self.assertIn("LIVE SERVER (JOIN HERE)", p_out)
        self.assertIn("100.105.88.41:25565", p_out)
        self.assertIn("SAMYANK (samyank-win11)", p_out)

    def test_offline_cloud_error_and_tailscale_offline_status_concise(self):
        from utils import cloud_sync, tui

        dns_exc = RuntimeError(
            "HTTPSConnectionPool(host='mc-host-coordinator.example.workers.dev', port=443): "
            "Max retries exceeded with url: /v1/cluster/x/state (Caused by NameResolutionError(\"Failed to resolve\"))"
        )
        cfg_c = {
            "cluster_id": "darkeeidea-smp",
            "node_id": "shivam-fedora",
            "node_name": "Shivam",
            "os": "linux",
            "server_dir": "/tmp/srv",
            "backups_dir": "/tmp/bkp",
            "mc_port": 25565,
            "voicechat_port": 24454,
            "cloud_coordinator_url": "https://mc-host-coordinator.example.workers.dev",
            "cloud_blob_sas_url": "https://blob.example/c?sig=1",
            "cluster_secret": "z" * 64,
        }
        with mock.patch.object(cloud_sync.requests, "request", side_effect=dns_exc):
            ok_s, msg_s, _ = cloud_sync.fetch_cloud_state(cfg_c)
        self.assertFalse(ok_s)
        self.assertEqual(msg_s, "No internet / DNS lookup failed")

        ts_off = {"connected": True, "online": False, "ipv4": "100.72.65.38", "backend_state": "Running"}
        own = {"owner_name": "Shivam", "owner_id": "shivam-fedora", "epoch": 48, "transfer_state": "idle"}
        rt = {"running": False, "tcp_port_open": False, "udp_voicechat_open": False}
        with mock.patch("sys.stdout", new_callable=io.StringIO) as buf:
            tui.print_status_box(cfg_c, own, rt, ts_off, (ok_s, msg_s, {}), [])
            out = tui._ANSI_RE.sub("", buf.getvalue())
        self.assertIn("Connected (100.72.65.38, offline)", out)
        self.assertIn("UNREACHABLE (No internet / DNS lookup failed)", out)

    def test_local_api_blocks_origin_dns_rebinding_missing_token_and_oversized_body(self):
        import http.client
        import json
        import socket
        import subprocess
        import tempfile
        import requests
        from utils.cluster_state import (
            LOCAL_TOKEN_HEADER,
            get_or_create_local_token,
            local_api_token_path,
            save_cluster_config,
            save_ownership,
            sign_cluster_headers,
            verify_cluster_headers,
        )

        # 1. Nonce replay rejection on identical signed payload, without polluting on tampered calls
        sec = "b" * 64
        payload = b'{"x":1}'
        hdrs = sign_cluster_headers(sec, "POST", "/v1/cluster/handover/prepare", payload, sender_id="node-r")
        ok1, _ = verify_cluster_headers(sec, "POST", "/v1/cluster/handover/prepare", hdrs, payload)
        self.assertTrue(ok1)
        ok_rep, msg_rep = verify_cluster_headers(sec, "POST", "/v1/cluster/handover/prepare", hdrs, payload)
        self.assertFalse(ok_rep)
        self.assertIn("replay", msg_rep.lower())

        # 2. Live mc_agent security checks: Origin, Host DNS-rebinding, X-MC-Local-Token, and 413 body cap
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            st = root / "state"
            srv = root / "srv"
            bkp = root / "bkp"
            srv.mkdir()
            bkp.mkdir()
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                ag_port = s.getsockname()[1]

            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st)}):
                save_cluster_config({
                    "enabled": True,
                    "cluster_id": "sec-test",
                    "cluster_secret": sec,
                    "node_id": "sec-node",
                    "node_name": "SecNode",
                    "allow_console": True,
                    "server_dir": str(srv),
                    "backups_dir": str(bkp),
                    "server_jar": "server.jar",
                    "mc_port": 25599,
                    "agent_port": ag_port,
                })
                save_ownership({"cluster_id": "sec-test", "epoch": 1, "owner_id": "sec-node", "mc_state": "stopped", "transfer_state": "idle"})
                tok = get_or_create_local_token()
                if os.name != "nt":
                    self.assertEqual(local_api_token_path().stat().st_mode & 0o777, 0o600)

            ag_env = os.environ.copy()
            ag_env["MC_CLUSTER_STATE_DIR"] = str(st)
            ag_env["MC_AGENT_BIND"] = "127.0.0.1"
            ag_env["MC_AGENT_PORT"] = str(ag_port)
            ag_env["PYTHONPATH"] = str(REPO_ROOT)
            proc = subprocess.Popen(
                [sys.executable, str(REPO_ROOT / "mc_agent.py")],
                cwd=str(REPO_ROOT),
                env=ag_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                base = f"http://127.0.0.1:{ag_port}"
                for _ in range(40):
                    try:
                        r_p = requests.get(f"{base}/v1/cluster/ping", timeout=0.5)
                        if r_p.status_code == 200:
                            break
                    except Exception:
                        time.sleep(0.1)

                # Ping hides local state_dir/cluster_id when Origin or non-loopback Host is sent
                p_orig = requests.get(f"{base}/v1/cluster/ping", headers={"Origin": "https://evil.example"}, timeout=2).json()
                self.assertTrue(p_orig["ok"])
                self.assertNotIn("state_dir", p_orig)
                self.assertNotIn("cluster_id", p_orig)

                # Missing / wrong X-MC-Local-Token -> 401 across GET and POST /v1/local/* (including agent-shutdown)
                for m, ep in (
                    ("GET", "/v1/local/status"),
                    ("POST", "/v1/local/console/send"),
                    ("POST", "/v1/local/stop"),
                    ("POST", "/v1/local/agent-shutdown"),
                ):
                    r_no = requests.request(m, f"{base}{ep}", json=({} if m == "POST" else None), timeout=2)
                    self.assertEqual(r_no.status_code, 401, f"{m} {ep} missing token got {r_no.status_code}")
                    r_bad = requests.request(m, f"{base}{ep}", headers={LOCAL_TOKEN_HEADER: "wrong"}, json=({} if m == "POST" else None), timeout=2)
                    self.assertEqual(r_bad.status_code, 401, f"{m} {ep} bad token got {r_bad.status_code}")

                # Browser Origin header -> 403 even if token were guessed/present
                for m, ep in (
                    ("GET", "/v1/local/status"),
                    ("POST", "/v1/local/console/send"),
                    ("POST", "/v1/local/stop"),
                    ("POST", "/v1/local/agent-shutdown"),
                ):
                    r_cs = requests.request(
                        m,
                        f"{base}{ep}",
                        headers={"Origin": "https://evil.example", LOCAL_TOKEN_HEADER: tok},
                        json=({"cmd": "op attacker"} if ep.endswith("send") else ({} if m == "POST" else None)),
                        timeout=2,
                    )
                    self.assertEqual(r_cs.status_code, 403, f"{m} {ep} Origin got {r_cs.status_code}")

                # DNS rebinding Host header -> 403 even with valid token
                conn = http.client.HTTPConnection("127.0.0.1", ag_port, timeout=2)
                conn.putrequest("POST", "/v1/local/console/send", skip_host=True)
                conn.putheader("Host", f"evil.example:{ag_port}")
                conn.putheader(LOCAL_TOKEN_HEADER, tok)
                conn.putheader("Content-Type", "application/json")
                conn.putheader("Content-Length", "2")
                conn.endheaders(b"{}")
                reb_resp = conn.getresponse()
                reb_resp.read()
                conn.close()
                self.assertEqual(reb_resp.status, 403)

                # Oversized Content-Length (> 2 MiB) -> 413 on both /v1/cluster/* and /v1/local/* without sending huge body
                for ep, hdr in (
                    ("/v1/cluster/handover/prepare", {}),
                    ("/v1/local/operation", {LOCAL_TOKEN_HEADER: tok}),
                ):
                    c2 = http.client.HTTPConnection("127.0.0.1", ag_port, timeout=2)
                    c2.putrequest("POST", ep)
                    c2.putheader("Content-Type", "application/json")
                    c2.putheader("Content-Length", str(5 * 1024 * 1024))
                    for hk, hv in hdr.items():
                        c2.putheader(hk, hv)
                    c2.endheaders()
                    resp_413 = c2.getresponse()
                    body_413 = json.loads(resp_413.read().decode("utf-8"))
                    c2.close()
                    self.assertEqual(resp_413.status, 413)
                    self.assertIn("limit", body_413.get("msg", "").lower())

                # Valid token + no Origin + loopback Host -> 200
                r_ok = requests.get(f"{base}/v1/local/status", headers={LOCAL_TOKEN_HEADER: tok}, timeout=2)
                self.assertEqual(r_ok.status_code, 200)
                self.assertTrue(r_ok.json()["ok"])

                r_sd = requests.post(f"{base}/v1/local/agent-shutdown", json={}, headers={LOCAL_TOKEN_HEADER: tok}, timeout=2)
                self.assertEqual(r_sd.status_code, 200)
                proc.wait(timeout=5)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=3)

    def test_updaters_syntax_state_preservation_and_running_guard(self):
        import json
        import shutil
        import socket
        import subprocess
        import tarfile
        import tempfile

        up_sh = REPO_ROOT / "update.sh"
        up_bat = REPO_ROOT / "update.bat"
        self.assertTrue(up_sh.is_file())
        self.assertTrue(up_bat.is_file())
        bat_bytes = up_bat.read_bytes()
        self.assertIn(b"\r\n", bat_bytes)
        self.assertNotIn(b"\n", bat_bytes.replace(b"\r\n", b""), "update.bat must use CRLF line endings")
        cmd_bytes = (REPO_ROOT / "windows" / "mcserver.cmd").read_bytes()
        self.assertNotIn(b"\n", cmd_bytes.replace(b"\r\n", b""), "mcserver.cmd must use CRLF line endings")
        bat_txt = bat_bytes.decode("utf-8")
        self.assertIn("#PS_START", bat_txt)
        self.assertIn("100.64.0.0/10", bat_txt)
        self.assertIn("archive/refs/heads", bat_txt)
        self.assertIn("install-windows.ps1", bat_txt)
        self.assertIn("alreadyInstalled", bat_txt)
        self.assertIn(r'-jar\s+.*($jarRegex)', bat_txt)
        self.assertIn("ErrorActionPreference = 'Continue'", bat_txt)
        self.assertIn("-EncodedCommand", bat_txt)
        self.assertNotIn('"/c `"`"$env:SELF`"', bat_txt)
        self.assertIn("local agent failed to start", bat_txt)
        self.assertIn("$swap.Pending", bat_txt)
        self.assertIn("$swap = @{ Pending = $false }", bat_txt)
        self.assertNotIn("swapPendingBackup", bat_txt)
        self.assertIn("runningExtraProfiles", bat_txt)
        self.assertIn("Test-StagedPython", bat_txt)

        real_bash = _find_working_bash()
        if real_bash:
            r_bn = subprocess.run([real_bash, "-n", str(up_sh)], capture_output=True, text=True, check=False)
            self.assertEqual(r_bn.returncode, 0, r_bn.stderr)

        if os.name != "nt" and shutil.which("bash"):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                xdg_data = root / "share"
                xdg_state = root / "state"
                lbin = root / "bin"
                installed_repo = xdg_data / "mc-host-manager" / "repo"
                state_dir = xdg_state / "mc-host-manager"
                installed_repo.mkdir(parents=True)
                state_dir.mkdir(parents=True)
                lbin.mkdir(parents=True)
                (installed_repo / "stale.py").write_text("# stale\n", encoding="utf-8")
                (state_dir / "cluster_config.json").write_text(json.dumps({"mc_port": 25588, "node_id": "keep-me"}), encoding="utf-8")
                (state_dir / ".mc-local-token").write_text("keep-secret-token\n", encoding="utf-8")

                # Build a minimal valid release tarball
                pkg_src = root / "passmyworld-cli-main"
                (pkg_src / "utils").mkdir(parents=True)
                (pkg_src / "linux").mkdir(parents=True)
                shutil.copy2(REPO_ROOT / "mc_cli.py", pkg_src / "mc_cli.py")
                shutil.copy2(REPO_ROOT / "mc_agent.py", pkg_src / "mc_agent.py")
                shutil.copy2(REPO_ROOT / "utils" / "cluster_state.py", pkg_src / "utils" / "cluster_state.py")
                shutil.copy2(REPO_ROOT / "linux" / "mcserver", pkg_src / "linux" / "mcserver")
                shutil.copy2(up_sh, pkg_src / "update.sh")
                shutil.copy2(up_bat, pkg_src / "update.bat")
                (pkg_src / "marker.txt").write_text("v-new\n", encoding="utf-8")
                tgz = root / "release.tar.gz"
                with tarfile.open(tgz, "w:gz") as tf:
                    tf.add(pkg_src, arcname="passmyworld-cli-main")
                txz = root / "release.tar.xz"
                with tarfile.open(txz, "w:xz") as tf:
                    tf.add(pkg_src, arcname="passmyworld-cli-main")

                env = os.environ.copy()
                env["XDG_DATA_HOME"] = str(xdg_data)
                env["XDG_STATE_HOME"] = str(xdg_state)
                env["MCH_LOCAL_BIN"] = str(lbin)

                # Help text uses current script filename (e.g. passmyworld-linux.sh)
                alias_sh = root / "passmyworld-linux.sh"
                shutil.copy2(up_sh, alias_sh)
                r_help = subprocess.run(["bash", str(alias_sh), "--help"], capture_output=True, text=True, check=False)
                self.assertEqual(r_help.returncode, 0)
                self.assertIn("passmyworld-linux.sh", r_help.stdout)

                # Update succeeds from .tar.xz AND atomic swap leaves zero .new/.bak dirs and preserves state/token
                r_ok = subprocess.run(
                    ["bash", str(up_sh), "--source", str(txz), "--no-restart"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r_ok.returncode, 0, r_ok.stdout + "\n" + r_ok.stderr)
                self.assertTrue((installed_repo / "marker.txt").is_file())
                self.assertFalse((installed_repo / "stale.py").exists())
                self.assertFalse(Path(str(installed_repo) + ".new").exists())
                self.assertFalse(Path(str(installed_repo) + ".bak").exists())
                self.assertTrue((lbin / "mcserver").is_file())
                self.assertEqual(json.loads((state_dir / "cluster_config.json").read_text(encoding="utf-8"))["node_id"], "keep-me")
                self.assertEqual((state_dir / ".mc-local-token").read_text(encoding="utf-8").strip(), "keep-secret-token")

                # Pre-swap Python syntax gate MUST reject broken Python package BEFORE touching existing repo
                bad_pkg = root / "bad-py-src"
                shutil.copytree(pkg_src, bad_pkg)
                (bad_pkg / "mc_agent.py").write_text("def broken(:\n", encoding="utf-8")
                r_badpy = subprocess.run(
                    ["bash", str(up_sh), "--source", str(bad_pkg), "--no-restart"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(r_badpy.returncode, 0)
                self.assertIn("syntax check failed", (r_badpy.stdout + r_badpy.stderr).lower())
                self.assertTrue((installed_repo / "marker.txt").is_file())

                # Post-swap failure (e.g. broken mc_cli agent start) MUST roll back to previous repo.bak
                home_clean = root / "clean_home"
                home_clean.mkdir()
                env_rb = dict(env)
                env_rb["HOME"] = str(home_clean)
                env_rb["XDG_CONFIG_HOME"] = str(home_clean / ".config")
                env_rb.pop("DBUS_SESSION_BUS_ADDRESS", None)
                env_rb.pop("XDG_RUNTIME_DIR", None)
                (installed_repo / "good_sentinel.txt").write_text("OLD_WORKING_VERSION\n", encoding="utf-8")
                bad_runtime_pkg = root / "bad-runtime-src"
                shutil.copytree(pkg_src, bad_runtime_pkg)
                (bad_runtime_pkg / "mc_cli.py").write_text("import sys\nsys.exit(42)\n", encoding="utf-8")
                r_rb = subprocess.run(
                    ["bash", str(up_sh), "--source", str(bad_runtime_pkg)],
                    env=env_rb,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(r_rb.returncode, 0)
                self.assertIn("rolling back", (r_rb.stdout + r_rb.stderr).lower())
                self.assertTrue((installed_repo / "good_sentinel.txt").is_file())
                self.assertFalse(Path(str(installed_repo) + ".bak").exists())

                # Fake Type=simple systemd unit returning 0 while agent never answers /v1/cluster/ping -> MUST roll back
                fake_bin = root / "fake_sys_bin"
                fake_bin.mkdir()
                fake_systemctl = fake_bin / "systemctl"
                fake_systemctl.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
                fake_systemctl.chmod(0o755)
                sd_unit_dir = Path(env_rb["XDG_CONFIG_HOME"]) / "systemd" / "user"
                sd_unit_dir.mkdir(parents=True, exist_ok=True)
                (sd_unit_dir / "mc-host-agent.service").write_text("[Unit]\nDescription=Fake\n", encoding="utf-8")
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_free:
                    s_free.bind(("127.0.0.1", 0))
                    dead_agent_port = s_free.getsockname()[1]
                (state_dir / "cluster_config.json").write_text(
                    json.dumps({"mc_port": 25588, "agent_port": dead_agent_port, "node_id": "keep-me"}),
                    encoding="utf-8",
                )
                env_sd = dict(env_rb)
                env_sd["PATH"] = f"{fake_bin}{os.pathsep}{env_rb.get('PATH', '')}"
                env_sd["MCH_AGENT_PING_TIMEOUT"] = "1.2"
                crash_pkg = root / "crash-agent-src"
                shutil.copytree(pkg_src, crash_pkg)
                (crash_pkg / "crashed_marker.txt").write_text("CRASHED_AGENT_VERSION\n", encoding="utf-8")
                r_sd_rb = subprocess.run(
                    ["bash", str(up_sh), "--source", str(crash_pkg)],
                    env=env_sd,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(r_sd_rb.returncode, 0)
                self.assertIn("rolling back", (r_sd_rb.stdout + r_sd_rb.stderr).lower())
                self.assertTrue((installed_repo / "good_sentinel.txt").is_file())
                self.assertFalse((installed_repo / "crashed_marker.txt").exists())
                self.assertFalse(Path(str(installed_repo) + ".bak").exists())

                # When configured mc_port is listening on loopback, BOTH normal and --install MUST refuse safely
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_mc:
                    s_mc.bind(("127.0.0.1", 0))
                    s_mc.listen(1)
                    busy_port = s_mc.getsockname()[1]
                    (state_dir / "cluster_config.json").write_text(json.dumps({"mc_port": busy_port}), encoding="utf-8")
                    for extra_flags in ([], ["--install"]):
                        r_busy = subprocess.run(
                            ["bash", str(up_sh), "--source", str(tgz), "--no-restart", *extra_flags],
                            env=env,
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        self.assertNotEqual(r_busy.returncode, 0)
                        self.assertIn("running", (r_busy.stdout + r_busy.stderr).lower())

                # Fresh system (no cluster_config.json / profiles/) MUST auto-route into install-linux.sh
                fresh_data = root / "fresh_share"
                fresh_state = root / "fresh_state"
                fresh_bin = root / "fresh_bin"
                fresh_home = root / "fresh_home"
                fresh_home.mkdir()
                fresh_env = os.environ.copy()
                fresh_env["HOME"] = str(fresh_home)
                fresh_env["XDG_DATA_HOME"] = str(fresh_data)
                fresh_env["XDG_STATE_HOME"] = str(fresh_state)
                fresh_env["XDG_CONFIG_HOME"] = str(fresh_home / ".config")
                fresh_env["MCH_LOCAL_BIN"] = str(fresh_bin)
                fresh_env["MC_SKIP_JAVA_INSTALL"] = "1"
                fresh_env["MC_SKIP_PLAYIT_INSTALL"] = "1"
                fresh_env.pop("DBUS_SESSION_BUS_ADDRESS", None)
                fresh_env.pop("XDG_RUNTIME_DIR", None)
                fresh_pkg = root / "fresh-src"
                shutil.copytree(REPO_ROOT, fresh_pkg, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
                try:
                    r_fresh = subprocess.run(
                        [
                            "bash", str(up_sh),
                            "--source", str(fresh_pkg),
                            "--non-interactive", "--skip-wizard", "--skip-tailscale", "--skip-playit", "--skip-firewall",
                        ],
                        env=fresh_env,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(r_fresh.returncode, 0, r_fresh.stdout + "\n" + r_fresh.stderr)
                    self.assertIn("Fresh system detected", r_fresh.stdout)
                    fresh_cfg_p = fresh_state / "mc-host-manager" / "cluster_config.json"
                    self.assertTrue(fresh_cfg_p.is_file())
                    self.assertTrue((fresh_bin / "mcserver").is_file())
                finally:
                    # Clean up any agent spawned by fresh install test so zero stray processes remain
                    from utils.cluster_state import LOCAL_TOKEN_HEADER, get_or_create_local_token
                    import requests
                    fresh_cfg_p = fresh_state / "mc-host-manager" / "cluster_config.json"
                    ag_p = 7842
                    if fresh_cfg_p.is_file():
                        try:
                            ag_p = int(json.loads(fresh_cfg_p.read_text(encoding="utf-8")).get("agent_port") or 7842)
                        except Exception:
                            pass
                    with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(fresh_state / "mc-host-manager")}):
                        tok_f = get_or_create_local_token()
                        try:
                            requests.post(
                                f"http://127.0.0.1:{ag_p}/v1/local/agent-shutdown",
                                json={},
                                headers={LOCAL_TOKEN_HEADER: tok_f},
                                timeout=2,
                            )
                        except Exception:
                            pass

        if os.name == "nt":
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                local_app = root / "LocalAppData"
                install_base = local_app / "mc-host-manager"
                win_repo = install_base / "repo"
                (win_repo / "utils").mkdir(parents=True)
                (win_repo / "windows").mkdir(parents=True)
                # Working previous install whose mc_cli.py cleanly handles 'agent start' without spawning background tasks
                (win_repo / "mc_cli.py").write_text("import sys\nsys.exit(0)\n", encoding="utf-8")
                (win_repo / "mc_agent.py").write_text("# old agent\n", encoding="utf-8")
                (win_repo / "utils" / "cluster_state.py").write_text("# old state\n", encoding="utf-8")
                (win_repo / "windows" / "mcserver.ps1").write_text("# old ps1\n", encoding="utf-8")
                (win_repo / "windows" / "mcserver.cmd").write_bytes(b"@echo off\r\nREM OLD\r\n")
                (win_repo / "good_win_sentinel.txt").write_text("OLD_WIN_VERSION\n", encoding="utf-8")

                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_free:
                    s_free.bind(("127.0.0.1", 0))
                    free_ag_port = s_free.getsockname()[1]
                (install_base / "cluster_config.json").write_text(
                    json.dumps({"mc_port": 25589, "agent_port": free_ag_port, "node_id": "keep-win"}),
                    encoding="utf-8",
                )
                (install_base / "python_path.txt").write_text(sys.executable, encoding="utf-8")

                # Broken update package: valid Python syntax, fails at 'mc_cli.py agent start' (exit 42)
                bad_win_pkg = root / "bad-win-pkg"
                shutil.copytree(win_repo, bad_win_pkg)
                (bad_win_pkg / "good_win_sentinel.txt").unlink()
                (bad_win_pkg / "broken_win_marker.txt").write_text("BROKEN_WIN_VERSION\n", encoding="utf-8")
                (bad_win_pkg / "mc_cli.py").write_text("import sys\nsys.exit(42)\n", encoding="utf-8")
                (bad_win_pkg / "windows" / "mcserver.cmd").write_bytes(b"@echo off\r\nREM BROKEN\r\n")

                win_env = os.environ.copy()
                win_env["LOCALAPPDATA"] = str(local_app)
                win_env["MCH_UPDATE_NOPAUSE"] = "1"
                r_win_rb = subprocess.run(
                    ["cmd.exe", "/c", str(up_bat), "--source", str(bad_win_pkg), "--no-pause"],
                    env=win_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                win_out = r_win_rb.stdout + "\n" + r_win_rb.stderr
                self.assertNotEqual(r_win_rb.returncode, 0, win_out)
                self.assertIn("rolling back", win_out.lower(), win_out)
                self.assertTrue((win_repo / "good_win_sentinel.txt").is_file(), win_out)
                self.assertFalse((win_repo / "broken_win_marker.txt").exists(), win_out)
                self.assertFalse(Path(str(win_repo) + ".bak").exists(), win_out)
                self.assertFalse(Path(str(win_repo) + ".new").exists(), win_out)
                self.assertIn(b"REM OLD", (install_base / "bin" / "mcserver.cmd").read_bytes())

    def test_rotate_secret_syncs_peer_without_revoking(self):
        import io
        import mc_cli
        from utils.cluster_state import load_cluster_config, save_cluster_config

        with tempfile.TemporaryDirectory() as tmp:
            st = Path(tmp) / "state"
            old_sec = "a" * 64
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st)}):
                save_cluster_config({
                    "enabled": True,
                    "cluster_id": "demo-smp",
                    "cluster_secret": old_sec,
                    "node_id": "host-a",
                    "node_name": "HostA",
                    "peers": {"friend-b": {"name": "FriendB", "endpoints": ["100.64.0.2:7842"], "port": 7842}},
                    "revoked_peers": [],
                })
                cfg = load_cluster_config()
                seen_posts = []

                def fake_post(_cfg, secret, peer_id, path, payload, **_kw):
                    seen_posts.append((secret, peer_id, path, payload))
                    return True, "100.64.0.2:7842"

                with mock.patch.object(mc_cli, "_post_signed_to_peer", side_effect=fake_post), \
                     mock.patch("sys.stdout", new_callable=io.StringIO) as out_buf:
                    rc = mc_cli.main(["rotate-secret"])

                self.assertEqual(rc, 0)
                new_cfg = load_cluster_config()
                self.assertNotEqual(new_cfg["cluster_secret"], old_sec)
                self.assertEqual(len(new_cfg["cluster_secret"]), 64)
                self.assertEqual(new_cfg["revoked_peers"], [])
                self.assertIn("friend-b", new_cfg["peers"])
                self.assertEqual(len(seen_posts), 1)
                self.assertEqual(seen_posts[0][0], old_sec)
                self.assertEqual(seen_posts[0][2], "/v1/cluster/rotate-secret")
                self.assertEqual(seen_posts[0][3], {"new_secret": new_cfg["cluster_secret"]})
                self.assertIn("Rotated shared cluster_secret", out_buf.getvalue())

    def test_dirty_cloud_owner_blocks_non_owner_sync_push_and_worker_mark_synced(self):
        import io
        import mc_cli
        from utils.cluster_state import save_cluster_config

        # 1. CLI guard: cmd_sync_push MUST refuse non-owner when Cloud state is (stopped, dirty), even with --force-seed
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv = root / "srv"
            srv.mkdir()
            st = root / "state"
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st)}):
                save_cluster_config({
                    "enabled": True,
                    "cluster_id": "demo-smp",
                    "cluster_secret": "b" * 64,
                    "node_id": "host-b",
                    "node_name": "HostB",
                    "server_dir": str(srv),
                    "coordinator_url": "https://coord.example",
                    "cloud_coordinator_url": "https://coord.example",
                    "cloud_blob_sas_url": "https://acct.blob.core.windows.net/c?sv=1",
                })
                dirty_state = {
                    "epoch": 4,
                    "owner_id": "host-a",
                    "owner_name": "HostA",
                    "mc_state": "stopped",
                    "sync_state": "dirty",
                    "manifest_sha256": "0" * 64,
                }
                for extra_args in ([], ["--force-seed"]):
                    with mock.patch.object(mc_cli, "inspect_minecraft_runtime", return_value={"running": False}), \
                         mock.patch.object(mc_cli, "fetch_cloud_state", return_value=(True, "ok", dict(dirty_state))), \
                         mock.patch.object(mc_cli, "push_server_to_cloud", side_effect=AssertionError("must not upload when dirty owner exists")), \
                         mock.patch("sys.stderr", new_callable=io.StringIO) as err_buf:
                        rc = mc_cli.main(["sync-push", *extra_args])
                    self.assertEqual(rc, 1)
                    self.assertIn("unsynced state (dirty)", err_buf.getvalue().lower())

        # 2. Worker DO logic (cloudflare_worker/worker.js): A(stopped, dirty) blocks B mark-synced with 409,
        #    while A retrying mark-synced or B after 'recover --confirm-peer-offline' succeeds (200)
        node_bin = shutil.which("node")
        self.assertIsNotNone(node_bin, "Node.js is required to verify cloudflare_worker/worker.js")
        worker_js = REPO_ROOT / "cloudflare_worker" / "worker.js"
        with tempfile.TemporaryDirectory() as jtmp:
            raw_worker = worker_js.read_text(encoding="utf-8")
            mjs_src = raw_worker.replace(
                'import { DurableObject } from "cloudflare:workers";',
                'class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }',
            )
            (Path(jtmp) / "worker_test.mjs").write_text(mjs_src, encoding="utf-8")
            driver = Path(jtmp) / "driver.mjs"
            driver.write_text(
                r"""
import assert from 'node:assert/strict';
import { ClusterLockDO } from './worker_test.mjs';

let savedPayload = null;
const nonces = new Map();
const mockCtx = {
  blockConcurrencyWhile: (fn) => fn(),
  storage: {
    sql: {
      exec(sql, ...args) {
        const s = sql.trim();
        if (s.startsWith('CREATE TABLE')) return { toArray: () => [] };
        if (s.startsWith('SELECT payload FROM cluster_state')) {
          return { toArray: () => (savedPayload === null ? [] : [{ payload: savedPayload }]) };
        }
        if (s.startsWith('INSERT OR REPLACE INTO cluster_state')) {
          savedPayload = args[0];
          return { toArray: () => [] };
        }
        if (s.startsWith('DELETE FROM seen_nonces')) {
          for (const [k, v] of nonces.entries()) {
            if (v < args[0]) nonces.delete(k);
          }
          return { toArray: () => [] };
        }
        if (s.startsWith('SELECT 1 FROM seen_nonces')) {
          return { toArray: () => (nonces.has(args[0]) ? [{ '1': 1 }] : []) };
        }
        if (s.startsWith('INSERT INTO seen_nonces')) {
          nonces.set(args[0], args[1]);
          return { toArray: () => [] };
        }
        return { toArray: () => [] };
      }
    }
  }
};

const doObj = new ClusterLockDO(mockCtx, {});
async function callDo(action, body) {
  const req = new Request(`https://worker.test/demo/${action}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  const resp = await doObj.fetch(req);
  return { status: resp.status, data: await resp.json() };
}

// 1. A starts -> running, dirty
let r = await callDo('acquire', { requester_id: 'host-a', requester_name: 'HostA', expected_epoch: 0 });
assert.equal(r.status, 200);
assert.equal(r.data.state.owner_id, 'host-a');
assert.equal(r.data.state.sync_state, 'dirty');

// 2. A stops Minecraft before upload finishes -> stopped, dirty
r = await callDo('mark-stopped', { node_id: 'host-a' });
assert.equal(r.status, 200);
assert.equal(r.data.state.mc_state, 'stopped');
assert.equal(r.data.state.sync_state, 'dirty');

// 3. B tries sync-push (mark-synced) -> MUST be rejected 409!
r = await callDo('mark-synced', { node_id: 'host-b', node_name: 'HostB', manifest_sha256: 'b'.repeat(64) });
assert.equal(r.status, 409);
assert.match(r.data.msg, /unsynced/i);
assert.equal(r.data.state.owner_id, 'host-a');
assert.equal(r.data.state.sync_state, 'dirty');

// 4. A retries upload -> mark-synced as owner succeeds (200)
r = await callDo('mark-synced', { node_id: 'host-a', node_name: 'HostA', manifest_sha256: 'a'.repeat(64) });
assert.equal(r.status, 200);
assert.equal(r.data.state.owner_id, 'host-a');
assert.equal(r.data.state.sync_state, 'synced');

// 5. Reset to A stopped+dirty, then B runs explicit recover -> B can mark-synced cleanly
r = await callDo('acquire', { requester_id: 'host-a', requester_name: 'HostA', expected_epoch: r.data.state.epoch });
assert.equal(r.status, 200);
r = await callDo('mark-stopped', { node_id: 'host-a' });
assert.equal(r.status, 200);
r = await callDo('recover', { requester_id: 'host-b', requester_name: 'HostB', confirm_peer_offline: true });
assert.equal(r.status, 200);
assert.equal(r.data.state.owner_id, 'host-b');
assert.equal(r.data.state.sync_state, 'synced');
r = await callDo('mark-synced', { node_id: 'host-b', node_name: 'HostB', manifest_sha256: 'c'.repeat(64) });
assert.equal(r.status, 200);
assert.equal(r.data.state.owner_id, 'host-b');
console.log('WORKER_DO_LOCK_OK');
""",
                encoding="utf-8",
            )
            driver_tail = """
// 6. Failed start abort-start restores previous synced state so friends are not locked out
const prevSha = 'd'.repeat(64);
r = await callDo('mark-synced', { node_id: 'host-a', node_name: 'HostA', manifest_sha256: prevSha, expected_epoch: r.data.state.epoch });
assert.equal(r.status, 200);
assert.equal(r.data.state.sync_state, 'synced');
const epochBeforeB = r.data.state.epoch;

// Stale expected_epoch on mark-synced rejected 409
const staleSync = await callDo('mark-synced', { node_id: 'host-a', node_name: 'HostA', manifest_sha256: 'e'.repeat(64), expected_epoch: epochBeforeB - 1 });
assert.equal(staleSync.status, 409);

// B acquires (running, dirty), then fails to boot and calls abort-start -> restores A stopped+synced!
r = await callDo('acquire', { requester_id: 'host-b', requester_name: 'HostB', expected_epoch: epochBeforeB });
assert.equal(r.status, 200);
assert.equal(r.data.state.mc_state, 'running');
assert.equal(r.data.state.sync_state, 'dirty');
r = await callDo('abort-start', { node_id: 'host-b' });
assert.equal(r.status, 200);
assert.equal(r.data.state.owner_id, 'host-a');
assert.equal(r.data.state.mc_state, 'stopped');
assert.equal(r.data.state.sync_state, 'synced');
assert.equal(r.data.state.manifest_sha256, prevSha);

// Another host (host-c) can now cleanly acquire without hitting a dirty deadlock
r = await callDo('acquire', { requester_id: 'host-c', requester_name: 'HostC', expected_epoch: r.data.state.epoch });
assert.equal(r.status, 200);
r = await callDo('abort-start', { node_id: 'host-c' });
assert.equal(r.status, 200);

// 7. release-reserve rejects empty node_id (400) and active cleanup reservation blocks mark-synced (409)
const badRel = await callDo('release-reserve', { node_id: '' });
assert.equal(badRel.status, 400);
const rsv = await callDo('reserve', { requester_id: 'host-c', requester_name: 'HostC', phase: 'cloud_cleanup', detail: 'pruning', ttl_s: 300 });
assert.equal(rsv.status, 200);
const blockedSync = await callDo('mark-synced', { node_id: 'host-a', node_name: 'HostA', manifest_sha256: 'f'.repeat(64) });
assert.equal(blockedSync.status, 409);
const badCommit = await callDo('commit-transfer', { new_owner_id: 'host-b', from_owner_id: 'wrong-owner' });
assert.equal(badCommit.status, 409);
assert.equal((await callDo('release-reserve', { node_id: 'host-c' })).status, 200);

// 8. Corrupt JSON in SQLite cluster_state fails closed (HTTP 500) instead of resetting epoch 0
savedPayload = '{not-valid-json';
const corruptReq = new Request('https://worker.test/demo/state', { method: 'GET' });
const corruptResp = await doObj.fetch(corruptReq);
assert.equal(corruptResp.status, 500);
"""
            driver.write_text(driver.read_text(encoding="utf-8").replace("console.log('WORKER_DO_LOCK_OK');", driver_tail + "\nconsole.log('WORKER_DO_LOCK_OK');"), encoding="utf-8")
            r_node = subprocess.run([node_bin, str(driver)], capture_output=True, text=True, check=False)
            self.assertEqual(r_node.returncode, 0, r_node.stdout + "\n" + r_node.stderr)
            self.assertIn("WORKER_DO_LOCK_OK", r_node.stdout)

    def test_startup_timeout_stops_java_and_pre_start_uses_expected_epoch_and_custom_level_name(self):
        import io
        import mc_cli
        from utils import cloud_sync, cluster_api
        from utils.cluster_state import save_cluster_config, save_ownership

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv = root / "srv"
            custom_world = srv / "sky_world"
            custom_world.mkdir(parents=True)
            (srv / "server.jar").write_bytes(b"JAR")
            (srv / "server.properties").write_text("level-name=sky_world\n", encoding="utf-8")
            (custom_world / "level.dat").write_bytes(b"CUSTOM_WORLD")
            st = root / "state"
            bkp = root / "backups"
            bkp.mkdir()

            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st)}):
                save_cluster_config({
                    "enabled": True,
                    "cluster_id": "custom-smp",
                    "cluster_secret": "c" * 64,
                    "node_id": "host-a",
                    "node_name": "HostA",
                    "server_dir": str(srv),
                    "backups_dir": str(bkp),
                    "server_jar": "server.jar",
                    "mc_port": 25577,
                    "cloud_coordinator_url": "https://coord.example",
                    "cloud_blob_sas_url": "https://acct.blob.core.windows.net/c?sv=1",
                })
                cfg = mc_cli.load_cluster_config()
                save_ownership({
                    "cluster_id": "custom-smp",
                    "epoch": 7,
                    "owner_id": "host-a",
                    "owner_name": "HostA",
                    "mc_state": "stopped",
                    "last_manifest_sha256": "a" * 64,
                })

                # 1. cmd_pre_start MUST respect level-name=sky_world (no false cloud restore) and pass expected_epoch=7 to acquire_cloud_lock
                seen_acq = []

                def fake_acq(_cfg, **kw):
                    seen_acq.append(kw)
                    return True, "ok", {"epoch": 8, "manifest_sha256": "a" * 64}

                with mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")), \
                     mock.patch.object(mc_cli, "fetch_cloud_state", return_value=(True, "ok", {"epoch": 7, "owner_id": "host-a", "mc_state": "stopped", "sync_state": "synced", "manifest_sha256": "a" * 64})), \
                     mock.patch.object(mc_cli, "pull_server_from_cloud", side_effect=AssertionError("should not pull when custom sky_world exists")), \
                     mock.patch.object(mc_cli, "acquire_cloud_lock", side_effect=fake_acq):
                    rc_pre = mc_cli.cmd_pre_start(cfg)
                self.assertEqual(rc_pre, 0)
                self.assertEqual(seen_acq[0].get("expected_epoch"), 7)

                # 2. /v1/local/start timeout (504) MUST stop lingering Java process before returning 504
                sent = []

                class _FakeHandler:
                    client_address = ("127.0.0.1", 55555)
                    headers = {
                        "Host": "127.0.0.1:7842",
                        mc_cli.LOCAL_TOKEN_HEADER: mc_cli.get_or_create_local_token(),
                        "Content-Length": "2",
                    }
                    rfile = io.BytesIO(b"{}")

                    def send_response(self, code):
                        self._code = code

                    def send_header(self, *_a):
                        pass

                    def end_headers(self):
                        pass

                    @property
                    def wfile(self):
                        return _FakeWfile()

                class _FakeWfile:
                    def write(self, b):
                        sent.append((getattr(handler, "_code", 0), json.loads(b.decode("utf-8"))))

                handler = _FakeHandler()

                class _StuckServer:
                    def is_running(self):
                        return True

                    def is_ready(self):
                        return False

                    def get_uptime_seconds(self):
                        return 0

                    def get_logs(self, _n):
                        return []

                    def get_pid(self):
                        return 99999

                    def start(self, *_a, **_kw):
                        return True, "started"

                    def stop(self, **_kw):
                        stop_calls.append(_kw)
                        return True

                stop_calls = []
                mono_tick = [0.0]

                def _advancing_monotonic():
                    mono_tick[0] += 200.0
                    return mono_tick[0]

                with mock.patch.object(cluster_api, "inspect_minecraft_runtime", return_value={"running": False, "tcp_port_open": False, "java_pids": []}), \
                     mock.patch.object(cluster_api, "wait_for_minecraft_stopped", return_value=(True, {})) as mock_wait_stop, \
                     mock.patch.object(cluster_api.win_providers, "stop_all") as mock_prov_stop, \
                     mock.patch.object(cluster_api.time, "monotonic", side_effect=_advancing_monotonic), \
                     mock.patch.object(cluster_api.time, "sleep"):
                    cluster_api.handle_cluster_post(handler, "/v1/local/start", _StuckServer())
                self.assertEqual(len(sent), 1)
                self.assertEqual(sent[0][0], 504)
                self.assertTrue(stop_calls)
                mock_prov_stop.assert_called_once()
                mock_wait_stop.assert_called_once()

                # 3. cleanup_cloud_storage (dry_run=False) MUST reserve & release cloud_cleanup lock around cleanup
                calls = []

                def fake_reserve(_cfg, **kw):
                    calls.append(("reserve", kw.get("phase")))
                    return True, "ok", {}

                def fake_release(_cfg):
                    calls.append(("release",))

                with mock.patch.object(cloud_sync, "fetch_cloud_state", return_value=(True, "ok", {"mc_state": "stopped", "sync_state": "synced", "manifest_sha256": "a" * 64})), \
                     mock.patch.object(cloud_sync, "reserve_cloud_start", side_effect=fake_reserve), \
                     mock.patch.object(cloud_sync, "release_cloud_reservation", side_effect=fake_release), \
                     mock.patch.object(cloud_sync, "_list_container_blobs", return_value={f"manifests/{'a' * 64}.json": {"last_modified_ts": 1.0}}), \
                     mock.patch.object(cloud_sync, "_http_session", side_effect=RuntimeError("abort after reserve")), \
                     self.assertRaisesRegex(RuntimeError, "abort after reserve"):
                    cloud_sync.cleanup_cloud_storage(cfg, keep_manifests=1, dry_run=False)
                self.assertEqual(calls, [("reserve", "cloud_cleanup"), ("release",)])

    def test_playit_srv_and_direct_ip_port_resolution_and_display(self):
        import io
        import os as _os
        import struct
        import mc_cli
        from utils import providers_win, tui

        # 1. Text extractor ignores local loopback and extracts .ply.gg or public IPv4:port
        self.assertEqual(
            providers_win._extract_playit_addr_from_text("local 127.0.0.1:25565 -> 147.185.221.225:60686"),
            "147.185.221.225:60686",
        )
        self.assertEqual(
            providers_win._extract_playit_addr_from_text("tunnel: lr-mystical.tun.ply.gg => 127.0.0.1:25565"),
            "lr-mystical.tun.ply.gg",
        )

        # 2. Pure-Python RFC 1035 DNS SRV + IPv4 resolution enriches bare Playit domain with :port + Direct IP:Port
        providers_win._PLAYIT_DNS_CACHE.clear()

        def _encode_name(host: str) -> bytes:
            return b"".join(bytes([len(p)]) + p.encode("ascii") for p in host.split(".") if p) + b"\x00"

        class _FakeDnsSock:
            def __init__(self):
                self._req = b""

            def settimeout(self, _t):
                pass

            def sendto(self, data, _addr):
                self._req = data

            def recvfrom(self, _n):
                txid = struct.unpack("!H", self._req[:2])[0]
                qname = _encode_name("_minecraft._tcp.fake-srv.tun.ply.gg")
                question = qname + struct.pack("!HH", 33, 1)
                target = _encode_name("fake-srv.tun.ply.gg")
                rdata = struct.pack("!HHH", 1, 1, 60686) + target
                # Answer uses compressed name pointer 0xC00C pointing to question QNAME
                answer = struct.pack("!HHHIH", 0xC00C, 33, 1, 60, len(rdata)) + rdata
                hdr = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
                return hdr + question + answer, ("1.1.1.1", 53)

            def close(self):
                pass

        with mock.patch("socket.socket", return_value=_FakeDnsSock()), \
             mock.patch("socket.gethostbyname", return_value="147.185.221.225"):
            ep = providers_win.resolve_playit_join_endpoints("fake-srv.tun.ply.gg", ttl_s=0)
        self.assertEqual(ep["playit"], "fake-srv.tun.ply.gg:60686")
        self.assertEqual(ep["playit_ip"], "147.185.221.225:60686")

        # 3. Both print_startup_summary (TUI) and _print_addresses (plain) show domain:port and Direct IP:Port cleanly
        cfg = {"cluster_id": "demo-smp", "mc_port": 25565, "voicechat_port": 24454}
        prov_res = {
            "results": {"playit": {"ok": True, "msg": "Playit active"}},
            "addresses": {"playit": "fake-srv.tun.ply.gg:60686", "playit_ip": "147.185.221.225:60686"},
        }
        with mock.patch("shutil.get_terminal_size", return_value=_os.terminal_size((96, 35))), \
             mock.patch("sys.stdout", new_callable=io.StringIO) as out_box:
            tui.print_startup_summary(cfg, "crossplay", ["playit"], prov_res, 1234, 1.5, "192.168.1.10", {})
        box_plain = tui._ANSI_RE.sub("", out_box.getvalue())
        self.assertIn("fake-srv.tun.ply.gg:60686", box_plain)
        self.assertIn("147.185.221.225:60686", box_plain)

        with mock.patch("sys.stdout", new_callable=io.StringIO) as out_plain:
            mc_cli._print_addresses(cfg, ["playit"], prov_res)
        self.assertIn("fake-srv.tun.ply.gg:60686", out_plain.getvalue())
        self.assertIn("147.185.221.225:60686", out_plain.getvalue())

    def test_multiserver_auto_port_allocation_server_properties_sync_and_playit_refcount(self):
        import base64
        import io
        import mc_cli
        import setup_wizard
        from utils import providers_win
        from utils.cluster_state import _atomic_write_json, load_cluster_config, sync_local_server_port_files

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            st_base = root / "state"
            srv1 = root / "srv1" / "server"
            srv2 = root / "srv2" / "server"
            srv3 = root / "srv3" / "server"
            for sd in (srv1, srv2, srv3):
                (sd / "config" / "voicechat").mkdir(parents=True, exist_ok=True)
                (sd / "server.jar").write_bytes(b"JAR")
                (sd / "server.properties").write_text("motd=Test\nserver-port=25565\nonline-mode=true\n", encoding="utf-8")
                (sd / "config" / "voicechat" / "voicechat-server.properties").write_text("port=24454\nmax_voice_distance=48\n", encoding="utf-8")

            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st_base), "MC_PAIR_SKIP_AUTO_IP": "1"}), \
                 mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "mock")):

                # 1. Profile 1 takes default 25565 / 24454
                rc1 = mc_cli.main([
                    "setup", "--non-interactive", "--role", "host", "--profile", "smp1",
                    "--cluster", "smp1", "--my-name", "Host", "--my-id", "host-1", "--server-path", str(srv1),
                ])
                self.assertEqual(rc1, 0)
                c1 = load_cluster_config()
                self.assertEqual(c1["mc_port"], 25565)
                self.assertEqual(c1["voicechat_port"], 24454)

                # 2. Profile 2 created WITHOUT explicit ports MUST auto-bump to 25566 / 24455 AND write server.properties + voicechat config!
                rc2 = mc_cli.main([
                    "setup", "--non-interactive", "--new-profile", "--profile", "smp2",
                    "--role", "host", "--cluster", "smp2", "--my-name", "Host", "--my-id", "host-1", "--server-path", str(srv2),
                ])
                self.assertEqual(rc2, 0)
                c2 = load_cluster_config()
                self.assertEqual(c2["mc_port"], 25566)
                self.assertEqual(c2["voicechat_port"], 24455)
                self.assertNotEqual(c2["agent_port"], c1["agent_port"])
                if os.name != "nt":
                    self.assertNotEqual(c2["tmux_session"], c1["tmux_session"])
                self.assertIn("server-port=25566", (srv2 / "server.properties").read_text(encoding="utf-8"))
                self.assertIn("port=24455", (srv2 / "config" / "voicechat" / "voicechat-server.properties").read_text(encoding="utf-8"))

                # 3. Joining a 3rd cluster whose token says mc_port=25565 MUST auto-bump local port to 25567
                tok_payload = {
                    "v": 2,
                    "cluster_id": "smp3",
                    "cluster_secret": "f" * 64,
                    "mc_port": 25565,
                    "voicechat_port": 24454,
                    "initial_owner_id": "friend-1",
                    "initial_owner_name": "Friend1",
                    "epoch": 1,
                    "peer": {"node_id": "friend-1", "name": "Friend1", "endpoints": ["100.64.0.9:7842"], "port": 7842},
                }
                tok = "MCHOST-PAIR-v1:" + base64.urlsafe_b64encode(json.dumps(tok_payload).encode("utf-8")).decode("ascii")
                with mock.patch("sys.stdout", new_callable=io.StringIO):
                    rc3 = mc_cli.main([
                        "--server", "smp3", "pair-join", tok,
                        "--my-id", "host-1", "--my-name", "Host", "--smp-root", str(srv3.parent),
                    ])
                self.assertEqual(rc3, 0)
                c3 = load_cluster_config()
                self.assertEqual(c3["mc_port"], 25567)
                self.assertEqual(c3["voicechat_port"], 24456)
                self.assertIn("server-port=25567", (srv3 / "server.properties").read_text(encoding="utf-8"))

                # 4. Idempotent sync_local_server_port_files: no-op when matching, repairs after pull overwrite
                self.assertFalse(sync_local_server_port_files(srv2, 25566, 24455))
                (srv2 / "server.properties").write_text("motd=Remote\nserver-port=25565\n", encoding="utf-8")
                self.assertTrue(sync_local_server_port_files(srv2, 25566, 24455))
                self.assertIn("server-port=25566", (srv2 / "server.properties").read_text(encoding="utf-8"))

                # 5. Shared systemd playit.service MUST stay running while another profile (smp1) is actively hosting or paused with Playit
                p1_state = st_base / "profiles" / "smp1"
                p2_state = st_base / "profiles" / "smp2"
                _atomic_write_json(p1_state / "cluster_ownership.json", {"cluster_id": "smp1", "owner_id": "host-1", "mc_state": "running", "active_providers": ["playit", "tailscale"]})
                with mock.patch.object(providers_win, "has_systemd_playit", return_value=True), \
                     mock.patch.object(providers_win, "_systemd_playit_active", return_value=True), \
                     mock.patch.object(providers_win, "inspect_minecraft_runtime", return_value={"running": True}), \
                     mock.patch.object(providers_win, "get_cluster_state_dir", return_value=p2_state), \
                     mock.patch.object(providers_win.subprocess, "run") as mock_sub:
                    mgr = providers_win.WindowsProviderManager()
                    ok_sp, msg_sp = mgr.stop_playit()
                self.assertTrue(ok_sp)
                self.assertIn("kept active", msg_sp.lower())
                mock_sub.assert_not_called()

                # Paused smp1 with Playit kept active ALSO protects playit.service even when Java process is stopped
                _atomic_write_json(p1_state / "cluster_ownership.json", {"cluster_id": "smp1", "owner_id": "host-1", "mc_state": "paused", "active_providers": ["playit", "tailscale"]})
                with mock.patch.object(providers_win, "has_systemd_playit", return_value=True), \
                     mock.patch.object(providers_win, "_systemd_playit_active", return_value=True), \
                     mock.patch.object(providers_win, "inspect_minecraft_runtime", return_value={"running": False}), \
                     mock.patch.object(providers_win, "get_cluster_state_dir", return_value=p2_state), \
                     mock.patch.object(providers_win.subprocess, "run") as mock_sub_p:
                    mgr = providers_win.WindowsProviderManager()
                    ok_sp_p, msg_sp_p = mgr.stop_playit()
                self.assertTrue(ok_sp_p)
                self.assertIn("kept active", msg_sp_p.lower())
                mock_sub_p.assert_not_called()

                # When smp1 is stopped, stop_playit actually stops playit.service cleanly
                _atomic_write_json(p1_state / "cluster_ownership.json", {"cluster_id": "smp1", "owner_id": "host-1", "mc_state": "stopped", "active_providers": []})
                with mock.patch.object(providers_win, "has_systemd_playit", return_value=True), \
                     mock.patch.object(providers_win, "_systemd_playit_active", return_value=True), \
                     mock.patch.object(providers_win, "inspect_minecraft_runtime", return_value={"running": False}), \
                     mock.patch.object(providers_win, "get_cluster_state_dir", return_value=p2_state), \
                     mock.patch.object(providers_win.subprocess, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")) as mock_sub2:
                    mgr = providers_win.WindowsProviderManager()
                    ok_sp2, msg_sp2 = mgr.stop_playit()
                self.assertTrue(ok_sp2)
                self.assertIn("stopped", msg_sp2.lower())
                mock_sub2.assert_called_once()


if __name__ == "__main__":
    unittest.main(verbosity=2)
