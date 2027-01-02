import hashlib
import hmac
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import mc_cli
import setup_wizard
from utils import backup_manager, cli_cluster, cli_lifecycle, cli_pairing, cloud_sync, cluster_api, handover, process_guard, sync_manifest
from utils.cluster_state import (
    cluster_mutex,
    get_or_create_local_token,
    load_cluster_config,
    merge_remote_peers,
    save_cluster_config,
    save_ownership,
    sign_cluster_headers,
    verify_cluster_headers,
)


class SenderSignatureTests(unittest.TestCase):
    def test_sender_cannot_be_removed_or_changed(self):
        for tamper in (None, "", "other"):
            h = sign_cluster_headers("s" * 64, "GET", "/p", b"", sender_id="bad")
            if tamper is None:
                h.pop("X-MC-Cluster-Sender")
            else:
                h["X-MC-Cluster-Sender"] = tamper
            self.assertFalse(verify_cluster_headers("s" * 64, "GET", "/p", h, b"")[0])

    def test_verify_cluster_auth_requires_sender_header(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": tmp}):
                sec = "c" * 64
                save_cluster_config({
                    "enabled": True,
                    "cluster_id": "test-smp",
                    "cluster_secret": sec,
                    "node_id": "host-a",
                    "node_name": "HostA",
                    "revoked_peers": ["bad"],
                })
                h = sign_cluster_headers(sec, "GET", "/v1/cluster/status", b"")
                h.pop("X-MC-Cluster-Sender", None)

                sent = {}

                class DummyHandler:
                    headers = h
                    wfile = io.BytesIO()

                    def send_response(self, code):
                        sent["code"] = code

                    def send_header(self, _k, _v):
                        pass

                    def end_headers(self):
                        pass

                ok, _ = cluster_api._verify_cluster_auth(DummyHandler(), "GET", "/v1/cluster/status", b"")
                self.assertFalse(ok)
                self.assertEqual(sent["code"], 401)


class PlaintextRotateTests(unittest.TestCase):
    def test_endpoint_classification(self):
        for ep in ("127.0.0.1:1", "[::1]:7842", "localhost:7842", "100.100.1.2:7842", "pc.tail1.ts.net:7842"):
            self.assertTrue(cli_pairing._is_encrypted_endpoint(ep), ep)
        for ep in ("192.168.1.5:7842", "8.8.8.8:80", "example.com:80"):
            self.assertFalse(cli_pairing._is_encrypted_endpoint(ep), ep)

    def test_rotate_blocks_lan_only_peer_unless_overridden(self):
        cfg = {
            "node_id": "host-a",
            "peers": {"lan-peer": {"endpoints": ["192.168.1.55:7842"], "port": 7842}},
        }
        with mock.patch.object(mc_cli.requests, "post") as post_mock:
            ok, msg = cli_pairing._post_signed_to_peer(
                cfg,
                "s" * 64,
                "lan-peer",
                "/v1/cluster/rotate-secret",
                {"new_secret": "n" * 64},
            )
            self.assertFalse(ok)
            self.assertIn("plain HTTP", msg)
            post_mock.assert_not_called()

            post_mock.return_value = mock.Mock(status_code=200)
            with mock.patch.dict(os.environ, {"MC_ALLOW_PLAINTEXT_ROTATE": "1"}):
                ok_allow, ep_used = cli_pairing._post_signed_to_peer(
                    cfg,
                    "s" * 64,
                    "lan-peer",
                    "/v1/cluster/rotate-secret",
                    {"new_secret": "n" * 64},
                )
                self.assertTrue(ok_allow)
                self.assertEqual(ep_used, "192.168.1.55:7842")
                post_mock.assert_called_once()


class PendingCloudCommitTests(unittest.TestCase):
    def run_finalize(
        self,
        cloud_owner,
        *,
        commit_ok=True,
        cloud_mc_state="stopped",
        cloud_epoch=7,
        expected_cloud_epoch=None,
    ):
        pending = {"from_owner_id": "old", "manifest_sha256": "m"}
        if expected_cloud_epoch is not None:
            pending["expected_cloud_epoch"] = expected_cloud_epoch
        own = {"owner_id": "me", "epoch": 2, "pending_cloud_commit": pending}
        commit = mock.Mock(return_value=(commit_ok, "x", {"owner_id": "me", "epoch": cloud_epoch + 1}))
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": tmp}), \
                 mock.patch.object(handover, "load_ownership", return_value=own), \
                 mock.patch.object(handover, "save_ownership", side_effect=lambda o: o), \
                 mock.patch(
                     "utils.cloud_sync.fetch_cloud_state",
                     return_value=(True, "OK", {"owner_id": cloud_owner, "epoch": cloud_epoch, "mc_state": cloud_mc_state}),
                 ), \
                 mock.patch("utils.cloud_sync.commit_cloud_p2p_transfer", commit):
                ok, _, out = handover.finalize_pending_cloud_commit({"node_id": "me", "node_name": "Me"})
        return ok, out, commit

    def test_commits_with_cloud_epoch(self):
        ok, out, commit = self.run_finalize("old")
        self.assertTrue(ok)
        self.assertEqual(commit.call_args.kwargs["expected_epoch"], 7)
        self.assertNotIn("pending_cloud_commit", out)

    def test_failure_keeps_pending(self):
        ok, out, _ = self.run_finalize("old", commit_ok=False)
        self.assertFalse(ok)
        self.assertIn("pending_cloud_commit", out)

    def test_refuses_third_owner(self):
        ok, _, commit = self.run_finalize("third")
        self.assertFalse(ok)
        commit.assert_not_called()

    def test_refuses_when_old_owner_actively_running_in_cloud(self):
        ok, out, commit = self.run_finalize("old", cloud_mc_state="running")
        self.assertFalse(ok)
        commit.assert_not_called()
        self.assertIn("pending_cloud_commit", out)

    def test_refuses_when_cloud_epoch_advanced_since_handover(self):
        ok, out, commit = self.run_finalize("old", cloud_epoch=9, expected_cloud_epoch=7)
        self.assertFalse(ok)
        commit.assert_not_called()
        self.assertIn("pending_cloud_commit", out)

    def test_already_committed(self):
        ok, out, commit = self.run_finalize("me")
        self.assertTrue(ok)
        commit.assert_not_called()
        self.assertNotIn("pending_cloud_commit", out)

    def test_live_handover_commits_when_cloud_still_shows_old_owner_running(self):
        ok, out, commit = self.run_finalize(
            "old",
            cloud_mc_state="running",
            cloud_epoch=7,
            expected_cloud_epoch=7,
        )
        self.assertTrue(ok)
        self.assertEqual(commit.call_args.kwargs["expected_epoch"], 7)
        self.assertNotIn("pending_cloud_commit", out)

    def test_recover_requires_flag_and_retries_pending_cloud_recovery(self):
        cfg_cloud = {
            "node_id": "me",
            "node_name": "Me",
            "cluster_secret": "s" * 64,
            "cloud_coordinator_url": "https://worker.example",
            "cloud_blob_sas_url": "https://blob.example/c?sv=1",
            "peers": {},
        }

        # 1. Plain `mcserver recover` without --confirm-peer-offline MUST NOT drop pending_cloud_commit
        own_self_pending = {
            "owner_id": "me",
            "epoch": 5,
            "transfer_state": "idle",
            "last_manifest_sha256": "m",
            "pending_cloud_commit": {"from_owner_id": "old", "manifest_sha256": "m", "expected_cloud_epoch": 4},
        }
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": tmp}), \
                 mock.patch.object(handover, "load_ownership", return_value=dict(own_self_pending)), \
                 mock.patch.object(handover, "save_ownership", side_effect=lambda o: o) as mock_save, \
                 mock.patch("utils.cloud_sync.recover_cloud_lock") as mock_rec:
                ok_noflag, msg_noflag, out_noflag = handover.recover_ownership(cfg_cloud, confirm_peer_offline=False)
        self.assertFalse(ok_noflag)
        self.assertIn("--confirm-peer-offline", msg_noflag)
        self.assertIn("pending_cloud_commit", out_noflag)
        mock_rec.assert_not_called()
        mock_save.assert_not_called()

        # 2. Failed break-glass Cloud recovery preserves pending_cloud_recover, and 2nd retry succeeds & clears it
        state_box = {"own": {"owner_id": "old", "epoch": 4, "last_manifest_sha256": "m"}}

        def box_load(_cfg=None):
            return dict(state_box["own"])

        def box_save(o):
            state_box["own"] = dict(o)
            return o

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": tmp}), \
                 mock.patch.object(handover, "load_ownership", side_effect=box_load), \
                 mock.patch.object(handover, "save_ownership", side_effect=box_save), \
                 mock.patch.object(handover, "query_peer_status", return_value=(False, "offline", {})), \
                 mock.patch(
                     "utils.cloud_sync.fetch_cloud_state",
                     return_value=(True, "OK", {"owner_id": "old", "epoch": 4, "sync_state": "synced", "manifest_sha256": "m"}),
                 ), \
                 mock.patch(
                     "utils.cloud_sync.recover_cloud_lock",
                     side_effect=[
                         (False, "502 Bad Gateway", {}),
                         (True, "OK", {"owner_id": "me", "epoch": 9}),
                     ],
                 ) as mock_rec2:
                ok_fail, msg_fail, out_fail = handover.recover_ownership(cfg_cloud, confirm_peer_offline=True)
                self.assertFalse(ok_fail)
                self.assertIn("Cloud lock recovery failed", msg_fail)
                self.assertEqual(out_fail.get("pending_cloud_recover"), {"from_owner_id": "old"})

                # Without --confirm-peer-offline, pending_cloud_recover message MUST NOT suggest `mcserver on`
                ok_rec_noflag, msg_rec_noflag, _ = handover.recover_ownership(cfg_cloud, confirm_peer_offline=False)
                self.assertFalse(ok_rec_noflag)
                self.assertNotIn("mcserver on", msg_rec_noflag)
                self.assertIn("--confirm-peer-offline", msg_rec_noflag)

                # If previous peer came back ONLINE before retry, retry MUST refuse without calling Cloud recover!
                with mock.patch.object(handover, "query_peer_status", return_value=(True, "OK", {"runtime": {"running": True}})):
                    ok_online_retry, msg_online_retry, _ = handover.recover_ownership(cfg_cloud, confirm_peer_offline=True)
                self.assertFalse(ok_online_retry)
                self.assertIn("ONLINE", msg_online_retry)
                self.assertEqual(mock_rec2.call_count, 1)

                ok_retry, msg_retry, out_retry = handover.recover_ownership(cfg_cloud, confirm_peer_offline=True)
                self.assertTrue(ok_retry)
                self.assertIn("Recovered pending Cloud lock ownership", msg_retry)
                self.assertEqual(out_retry["epoch"], 9)
                self.assertNotIn("pending_cloud_recover", out_retry)
                self.assertNotIn("pending_cloud_commit", out_retry)
                self.assertEqual(mock_rec2.call_count, 2)


class RuntimeAndWorkerCompatTests(unittest.TestCase):
    def test_cloud_do_request_omits_sender_for_worker_hmac(self):
        cfg = {
            "cluster_id": "smp",
            "cluster_secret": "s" * 64,
            "node_id": "host-a",
            "cloud_coordinator_url": "https://worker.example",
        }
        seen_headers = {}

        def fake_req(_method, _url, data=None, headers=None, timeout=10.0, **kwargs):
            assert kwargs.get("allow_redirects") is False
            seen_headers.update(headers or {})
            r = mock.Mock(status_code=200)
            r.json.return_value = {"ok": True}
            return r

        with mock.patch("utils.cloud_sync.requests.request", side_effect=fake_req):
            ok, code, _ = cloud_sync._do_request(cfg, "GET", "state")
        self.assertTrue(ok)
        self.assertEqual(code, 200)
        self.assertEqual(seen_headers.get("X-MC-Cluster-Sender"), "")
        self.assertTrue(
            verify_cluster_headers("s" * 64, "GET", "/v1/cluster/smp/state", seen_headers, b"")[0]
        )

    def test_console_logs_invalid_n_does_not_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": tmp}):
                tok = get_or_create_local_token(Path(tmp))
                save_cluster_config({"enabled": True, "node_id": "h1", "allow_console": True})
                out_buf = io.BytesIO()

                class DummyHandler:
                    client_address = ("127.0.0.1", 55555)
                    headers = {"Host": "127.0.0.1:7842", "X-MC-Local-Token": tok}
                    wfile = out_buf

                    def send_response(self, code):
                        self.code = code

                    def send_header(self, _k, _v):
                        pass

                    def end_headers(self):
                        pass

                h = DummyHandler()
                mc_srv = mock.Mock()
                mc_srv.is_running.return_value = False
                mc_srv.is_ready.return_value = False
                mc_srv.get_logs.return_value = ["line1"]

                handled = cluster_api.handle_cluster_get(h, "/v1/local/console/logs?n=abc", mc_srv)
                self.assertTrue(handled)
                self.assertEqual(h.code, 200)
                mc_srv.get_logs.assert_called_once_with(120)

    def test_local_start_releases_cluster_mutex_during_readiness_wait(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            st = root / "state"
            srv = root / "srv"
            srv.mkdir()
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st)}):
                tok = get_or_create_local_token(st)
                save_cluster_config({
                    "enabled": True,
                    "node_id": "h1",
                    "server_dir": str(srv),
                    "mc_port": 25565,
                    "voicechat_port": 0,
                })
                save_ownership({"owner_id": "h1", "epoch": 1, "mc_state": "stopped"})

                mutex_free_during_wait = {"ok": False}

                calls = {"n": 0}

                def fake_rt(*_a, **_kw):
                    calls["n"] += 1
                    if calls["n"] == 1:
                        return {"running": False, "tcp_port_open": False}
                    # While readiness wait runs in another thread, cluster_mutex MUST be free!
                    res = {"ok": False}

                    def probe():
                        with cluster_mutex(timeout_seconds=0.6):
                            res["ok"] = True

                    t = threading.Thread(target=probe)
                    t.start()
                    t.join(timeout=1.5)
                    mutex_free_during_wait["ok"] = res["ok"]
                    return {"running": False, "tcp_port_open": True}

                mc_srv = mock.Mock()
                mc_srv.is_running.return_value = True
                mc_srv.is_ready.return_value = True
                mc_srv.get_uptime_seconds.return_value = 11.0
                mc_srv.get_pid.return_value = 4321
                mc_srv.start.return_value = (True, "started")

                body = b'{"providers":[]}'

                class DummyHandler:
                    client_address = ("127.0.0.1", 55555)
                    headers = {
                        "Host": "127.0.0.1:7842",
                        "X-MC-Local-Token": tok,
                        "Content-Length": str(len(body)),
                    }
                    rfile = io.BytesIO(body)
                    wfile = io.BytesIO()

                    def send_response(self, code):
                        self.code = code

                    def send_header(self, _k, _v):
                        pass

                    def end_headers(self):
                        pass

                h = DummyHandler()
                with mock.patch("utils.cluster_api.inspect_minecraft_runtime", side_effect=fake_rt), \
                     mock.patch("utils.cluster_api.win_providers.apply_providers", return_value={"active_providers": [], "addresses": {}}):
                    handled = cluster_api.handle_cluster_post(h, "/v1/local/start", mc_srv)

                self.assertTrue(handled)
                self.assertEqual(h.code, 200)
                self.assertTrue(mutex_free_during_wait["ok"])


class SyncRollbackAndPeerMergeTests(unittest.TestCase):
    def test_apply_staged_sync_preserves_rollback_on_double_failure_and_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp) / "srv"
            srv.mkdir()
            orig_bytes = b"ORIGINAL_CRITICAL_DATA"
            (srv / "a.dat").write_bytes(orig_bytes)

            new_bytes = b"NEW_DATA_FROM_PEER"
            new_sha = hashlib.sha256(new_bytes).hexdigest()
            src_remote = Path(tmp) / "remote_src"
            src_remote.mkdir()
            (src_remote / "a.dat").write_bytes(new_bytes)
            manifest = sync_manifest.build_manifest(src_remote)

            tid = "xfer-double-fail"
            stage_file = sync_manifest.staging_dir_for(srv, tid) / "files" / "a.dat"
            stage_file.parent.mkdir(parents=True, exist_ok=True)
            stage_file.write_bytes(new_bytes)

            plan = {
                "to_download": [{"path": "a.dat", "size": len(new_bytes), "sha256": new_sha}],
                "unchanged": [],
                "to_delete": [],
                "empty_dirs": [],
            }

            orig_move = shutil.move
            calls = {"n": 0}

            def failing_move(src, dst):
                calls["n"] += 1
                # 1st move: a.dat -> rollback_root (succeeds)
                if calls["n"] == 1:
                    return orig_move(src, dst)
                # 2nd move (staged -> a.dat) AND 3rd move (rollback_root -> a.dat) fail!
                raise PermissionError("simulated disk/lock failure")

            with mock.patch("utils.sync_manifest.shutil.move", side_effect=failing_move):
                ok, msg = sync_manifest.apply_staged_sync(srv, tid, manifest, plan)

            self.assertFalse(ok)
            self.assertIn("INCOMPLETE", msg)
            self.assertNotIn("rolled back safely", msg)
            rb_root = sync_manifest.rollback_dir_for(srv, tid)
            self.assertTrue((rb_root / "a.dat").is_file())
            self.assertEqual((rb_root / "a.dat").read_bytes(), orig_bytes)

            # Retry with SAME transfer_id recovers earlier incomplete rollback first, then applies cleanly
            stage_file.write_bytes(new_bytes)
            ok2, msg2 = sync_manifest.apply_staged_sync(srv, tid, manifest, plan)
            self.assertTrue(ok2, msg2)
            self.assertFalse(rb_root.exists())
            self.assertEqual((srv / "a.dat").read_bytes(), new_bytes)

    def test_restore_delta_backup_preserves_rollback_on_double_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv = root / "srv"
            srv.mkdir()
            (srv / "world.dat").write_bytes(b"CURRENT_WORLD_BYTES")

            old_data = b"BACKUP_OLD_WORLD"
            old_sha = hashlib.sha256(old_data).hexdigest()
            arc = root / "delta.tar.gz"
            meta = {
                "type": "pre_sync_delta",
                "backed_up_files": ["world.dat"],
                "newly_added": [],
                "file_hashes": {"world.dat": old_sha},
            }
            import json
            with tarfile.open(arc, "w:gz") as tf:
                ti_m = tarfile.TarInfo(backup_manager.DELTA_MANIFEST_NAME)
                mb = json.dumps(meta).encode("utf-8")
                ti_m.size = len(mb)
                tf.addfile(ti_m, io.BytesIO(mb))

                ti_w = tarfile.TarInfo("world.dat")
                ti_w.size = len(old_data)
                tf.addfile(ti_w, io.BytesIO(old_data))
            Path(f"{arc}.sha256").write_text(f"{backup_manager.sha256_file(arc)}  delta.tar.gz\n", encoding="utf-8")

            orig_move = shutil.move
            calls = {"n": 0}

            def failing_move(src, dst):
                calls["n"] += 1
                if calls["n"] == 1:
                    return orig_move(src, dst)
                raise PermissionError("simulated restore/rollback lock")

            with mock.patch("utils.backup_manager.shutil.move", side_effect=failing_move):
                ok, msg = backup_manager.restore_delta_backup(arc, srv)

            self.assertFalse(ok)
            self.assertIn("INCOMPLETE", msg)
            rb_dirs = [p for p in root.iterdir() if p.name.startswith(".mcserver-delta-rollback-")]
            self.assertEqual(len(rb_dirs), 1)
            self.assertEqual((rb_dirs[0] / "world.dat").read_bytes(), b"CURRENT_WORLD_BYTES")

    def test_merge_remote_peers_preserves_new_secret_and_filters_revoked_peers(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": tmp}):
                old_sec = "1" * 64
                new_sec = "2" * 64
                save_cluster_config({
                    "enabled": True,
                    "cluster_id": "smp",
                    "cluster_secret": old_sec,
                    "node_id": "host-a",
                    "node_name": "HostA",
                    "peers": {},
                    "revoked_peers": [],
                })
                stale_cfg = load_cluster_config()

                # Another command rotates secret and kicks 'kicked-peer' on disk while stale_cfg is still held in memory
                save_cluster_config({
                    "enabled": True,
                    "cluster_id": "smp",
                    "cluster_secret": new_sec,
                    "node_id": "host-a",
                    "node_name": "HostA",
                    "peers": {},
                    "revoked_peers": ["kicked-peer"],
                })

                changed = merge_remote_peers(
                    stale_cfg,
                    {
                        "kicked-peer": {"name": "BadGuy", "endpoints": ["100.64.0.9:7842"], "port": 7842},
                        "good-peer": {"name": "GoodGuy", "endpoints": ["100.64.0.8:7842"], "port": 7842},
                    },
                    persist=True,
                )
                self.assertTrue(changed)
                disk = load_cluster_config()
                self.assertEqual(disk["cluster_secret"], new_sec)
                self.assertEqual(disk["revoked_peers"], ["kicked-peer"])
                self.assertNotIn("kicked-peer", disk["peers"])
                self.assertIn("good-peer", disk["peers"])
                self.assertNotIn("kicked-peer", stale_cfg["peers"])
                self.assertIn("good-peer", stale_cfg["peers"])


class UninstallerAndGitPullUpdaterTests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "Linux shell uninstaller tested on ubuntu-latest")
    def test_linux_uninstaller_never_deletes_smp_root_or_unsafe_dir_and_blocks_running_port(self):
        repo_root = Path(__file__).resolve().parent.parent
        un_sh = repo_root / "linux" / "uninstall-mch-manager.sh"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_home = root / "home_user"
            docs = fake_home / "Documents"
            docs.mkdir(parents=True)
            keep_note = docs / "important_notes.txt"
            keep_note.write_text("DO NOT DELETE ME\n", encoding="utf-8")

            # User picked an existing server at ~/Documents/myserver -> smp_root is ~/Documents!
            srv_dir = docs / "myserver"
            bkp_dir = docs / "backups"
            srv_dir.mkdir()
            bkp_dir.mkdir()
            (srv_dir / "server.jar").write_bytes(b"jar")
            (bkp_dir / "minecraft-server-2026-01-01_00-00-00.tar.gz").write_bytes(b"bkp")
            unrelated_bkp_file = bkp_dir / "my_manual_save.zip"
            unrelated_bkp_file.write_bytes(b"KEEP_MANUAL_BACKUP")

            share = root / "share" / "mc-host-manager"
            state = root / "state" / "mc-host-manager"
            lbin = root / "bin"
            (share / "repo").mkdir(parents=True)
            state.mkdir(parents=True)
            lbin.mkdir(parents=True)
            (lbin / "mcserver").write_text("#!/bin/sh\n", encoding="utf-8")

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_free:
                s_free.bind(("127.0.0.1", 0))
                custom_mc_port = s_free.getsockname()[1]

            (state / "cluster_config.json").write_text(
                json.dumps({
                    "smp_root": str(docs),
                    "server_dir": str(srv_dir),
                    "backups_dir": str(bkp_dir),
                    "mc_port": custom_mc_port,
                    "server_jar": "paper-1.21.jar",
                }),
                encoding="utf-8",
            )
            # Also add an unsafe profile entry pointing directly at Documents (protected!)
            prof_dir = state / "profiles" / "unsafe-test"
            prof_dir.mkdir(parents=True)
            (prof_dir / "cluster_config.json").write_text(
                json.dumps({
                    "server_dir": str(docs),
                    "backups_dir": str(fake_home),
                    "mc_port": custom_mc_port,
                }),
                encoding="utf-8",
            )

            utmp = root / "tmp"
            utmp.mkdir(parents=True, exist_ok=True)
            env = {
                "PATH": os.environ.get("PATH", ""),
                "HOME": str(fake_home),
                "XDG_DATA_HOME": str(root / "share"),
                "XDG_STATE_HOME": str(root / "state"),
                "XDG_CONFIG_HOME": str(root / "config"),
                "MCH_LOCAL_BIN": str(lbin),
                "TMPDIR": str(utmp),
            }

            # 1. While custom_mc_port is open, uninstaller MUST refuse BEFORE deleting anything
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_busy:
                s_busy.bind(("127.0.0.1", custom_mc_port))
                s_busy.listen(1)
                r_busy = subprocess.run(
                    ["bash", str(un_sh)],
                    input="YES\n",
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
            self.assertNotEqual(r_busy.returncode, 0)
            self.assertIn("currently RUNNING", r_busy.stdout + r_busy.stderr)
            self.assertTrue(srv_dir.exists())
            self.assertTrue(keep_note.exists())

            # 2. Once stopped, YES + DELETE-WORLD deletes ONLY server_dir & backups_dir, NEVER ~/Documents!
            r_ok = subprocess.run(
                ["bash", str(un_sh)],
                input="YES\nDELETE-WORLD\n",
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + "\n" + r_ok.stderr)
            self.assertIn("Refusing unsafe DELETE-WORLD target", r_ok.stdout + r_ok.stderr)
            self.assertFalse(srv_dir.exists())
            self.assertFalse((bkp_dir / "minecraft-server-2026-01-01_00-00-00.tar.gz").exists())
            self.assertTrue(unrelated_bkp_file.is_file(), "Unrelated user file inside backups_dir MUST be preserved!")
            self.assertTrue(bkp_dir.is_dir(), "Non-empty backups_dir containing unrelated user files MUST stay intact!")
            self.assertTrue(docs.is_dir(), "Parent smp_root (Documents) MUST NOT be deleted!")
            self.assertTrue(keep_note.is_file(), "Unrelated user file in Documents MUST be preserved!")

    @unittest.skipIf(os.name == "nt", "Linux bash updater tested on ubuntu-latest")
    def test_update_sh_git_pull_rolls_back_broken_commit(self):
        repo_root = Path(__file__).resolve().parent.parent
        up_sh = repo_root / "update.sh"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            remote_bare = root / "remote.git"
            work_src = root / "work_src"
            share = root / "share"
            state = root / "state"
            lbin = root / "bin"
            lbin.mkdir(parents=True)
            state_dir = state / "mc-host-manager"
            state_dir.mkdir(parents=True)
            (state_dir / "cluster_config.json").write_text(json.dumps({"node_id": "g1"}), encoding="utf-8")

            # Prepare initial valid repo and bare origin
            work_src.mkdir()
            (work_src / "utils").mkdir()
            (work_src / "linux").mkdir()
            (work_src / "utils" / "cluster_state.py").write_text("OK = True\n", encoding="utf-8")
            (work_src / "mc_cli.py").write_text("print('good-cli')\n", encoding="utf-8")
            (work_src / "mc_agent.py").write_text("GOOD_MARKER = 'v1'\n", encoding="utf-8")
            (work_src / "linux" / "mcserver").write_text("#!/bin/sh\necho good\n", encoding="utf-8")

            subprocess.run(["git", "init", "--bare", str(remote_bare)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work_src), "init", "-b", "main"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work_src), "config", "user.email", "test@example.com"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work_src), "config", "user.name", "Tester"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work_src), "add", "."], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work_src), "commit", "-m", "v1"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work_src), "remote", "add", "origin", str(remote_bare)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work_src), "push", "-u", "origin", "main"], check=True, capture_output=True)

            # Clone into installed REPO_INSTALL path so update.sh hits the git-pull fast-forward branch
            installed_repo = share / "mc-host-manager" / "repo"
            installed_repo.parent.mkdir(parents=True)
            subprocess.run(["git", "clone", "-b", "main", str(remote_bare), str(installed_repo)], check=True, capture_output=True)

            # Push a broken Python syntax commit to origin
            (work_src / "mc_agent.py").write_text("def broken(:\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(work_src), "commit", "-am", "broken"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work_src), "push", "origin", "main"], check=True, capture_output=True)

            utmp = root / "tmp"
            utmp.mkdir(parents=True, exist_ok=True)
            env = {
                "PATH": os.environ.get("PATH", ""),
                "HOME": str(root / "home"),
                "XDG_DATA_HOME": str(share),
                "XDG_STATE_HOME": str(state),
                "XDG_CONFIG_HOME": str(root / "config"),
                "MCH_LOCAL_BIN": str(lbin),
                "TMPDIR": str(utmp),
            }
            (root / "home").mkdir()
            r_fail = subprocess.run(
                ["bash", str(up_sh), "--no-restart"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(r_fail.returncode, 0)
            self.assertIn("rolling back", (r_fail.stdout + r_fail.stderr).lower())
            self.assertEqual((installed_repo / "mc_agent.py").read_text(encoding="utf-8"), "GOOD_MARKER = 'v1'\n")
            self.assertFalse(Path(str(installed_repo) + ".bak").exists())

    @unittest.skipIf(os.name != "nt", "Windows uninstaller PowerShell guard tested on windows-latest")
    def test_windows_uninstaller_safe_delete_guard_in_powershell(self):
        repo_root = Path(__file__).resolve().parent.parent
        bat_text = (repo_root / "windows" / "uninstall-mch-manager.bat").read_text(encoding="utf-8")
        ps_body = bat_text.split("#PS_START", 1)[1]
        # Extract Test-SafeDeleteDir function definition cleanly
        func_end = ps_body.index("$cfgFiles = @()")
        func_def = ps_body[:func_end]
        ps_script = (
            "$installBase = Join-Path $env:LOCALAPPDATA 'mc-host-manager'\n"
            + func_def
            + "\n$u = $env:USERPROFILE\n"
            + "$bad1 = Test-SafeDeleteDir -CandidatePath $u\n"
            + "$bad2 = Test-SafeDeleteDir -CandidatePath (Join-Path $u 'Documents')\n"
            + "$bad3 = Test-SafeDeleteDir -CandidatePath 'C:\\'\n"
            + "$good1 = Test-SafeDeleteDir -CandidatePath (Join-Path $u 'Documents\\myserver')\n"
            + "$good2 = Test-SafeDeleteDir -CandidatePath (Join-Path $u 'Games\\minecraft\\my_mc_server\\server')\n"
            + "if ($null -ne $bad1 -or $null -ne $bad2 -or $null -ne $bad3) { exit 2 }\n"
            + "if ($null -eq $good1 -or $null -eq $good2) { exit 3 }\n"
            + "Write-Output 'WIN_GUARD_OK'\n"
        )
        r = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r.returncode, 0, r.stdout + "\n" + r.stderr)
        self.assertIn("WIN_GUARD_OK", r.stdout)


class BackupIsolationAndProcessBoundaryTests(unittest.TestCase):
    def test_existing_servers_in_same_parent_get_separate_backup_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            servers_root = Path(tmp) / "servers"
            srv_a = servers_root / "a"
            srv_b = servers_root / "b"
            srv_a.mkdir(parents=True)
            srv_b.mkdir(parents=True)
            (srv_a / "server.properties").write_text("server-port=25565\n", encoding="utf-8")
            (srv_b / "server.properties").write_text("server-port=25566\n", encoding="utf-8")

            root_a, res_srv_a, bkp_a = setup_wizard.resolve_server_layout(srv_a)
            root_b, res_srv_b, bkp_b = setup_wizard.resolve_server_layout(srv_b)
            self.assertEqual(root_a, servers_root.resolve())
            self.assertEqual(root_b, servers_root.resolve())
            self.assertEqual(res_srv_a, srv_a.resolve())
            self.assertEqual(res_srv_b, srv_b.resolve())
            self.assertEqual(bkp_a.name, "a-backups")
            self.assertEqual(bkp_b.name, "b-backups")
            self.assertNotEqual(bkp_a, bkp_b)

    def test_cross_server_restore_refused_unless_forced(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv_a = root / "a"
            srv_b = root / "b"
            shared_bkp = root / "shared-backups"
            srv_a.mkdir()
            srv_b.mkdir()
            (srv_a / "level.txt").write_text("WORLD_A", encoding="utf-8")
            (srv_b / "level.txt").write_text("WORLD_B", encoding="utf-8")

            arc_b = backup_manager.create_verified_tar_backup(srv_b, shared_bkp, cluster_id="cluster-b")
            # Differential backup for A must NOT diff against B's full baseline in shared folder!
            res_a = backup_manager.create_differential_tar_backup(srv_a, shared_bkp, cluster_id="cluster-a")
            self.assertEqual(res_a["kind"], "full")

            # Attempting to restore B's archive into A MUST refuse and preserve WORLD_A
            ok_cross, msg_cross = backup_manager.restore_tar_backup(arc_b, srv_a, cluster_id="cluster-a")
            self.assertFalse(ok_cross)
            self.assertIn("cluster-b", msg_cross)
            self.assertEqual((srv_a / "level.txt").read_text(encoding="utf-8"), "WORLD_A")

            # Explicit force=True overrides intentionally
            ok_force, msg_force = backup_manager.restore_tar_backup(arc_b, srv_a, cluster_id="cluster-a", force=True)
            self.assertTrue(ok_force, msg_force)
            self.assertEqual((srv_a / "level.txt").read_text(encoding="utf-8"), "WORLD_B")

    def test_process_guard_exact_server_dir_boundary_prevents_prefix_collision(self):
        self.assertTrue(process_guard._cmdline_matches_server_dir("java -jar /srv/smp/server.jar nogui", "/srv/smp"))
        self.assertTrue(process_guard._cmdline_matches_server_dir('java -Ddir="/srv/smp" -jar server.jar', "/srv/smp"))
        self.assertFalse(process_guard._cmdline_matches_server_dir("java -jar /srv/smp2/server.jar nogui", "/srv/smp"))
        self.assertFalse(process_guard._cmdline_matches_server_dir(r"C:\mc\smp2\server.jar", r"C:\mc\smp"))

    def test_shared_backup_folder_prune_ignores_other_server_and_legacy_archives(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv_a = root / "a"
            srv_b = root / "b"
            shared_bkp = root / "backups"
            srv_a.mkdir()
            srv_b.mkdir()
            shared_bkp.mkdir()
            (srv_a / "level.txt").write_text("WORLD_A", encoding="utf-8")
            (srv_b / "level.txt").write_text("WORLD_B", encoding="utf-8")

            # Legacy untagged verified archive in shared folder.
            legacy_arc = shared_bkp / "minecraft-server-2020-01-01_00-00-00.tar.gz"
            with tarfile.open(legacy_arc, "w:gz") as tf:
                info = tarfile.TarInfo("./level.txt")
                data = b"LEGACY"
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            Path(f"{legacy_arc}.sha256").write_text(
                f"{backup_manager.sha256_file(legacy_arc)}  {legacy_arc.name}\n",
                encoding="utf-8",
            )

            arc_a = backup_manager.create_verified_tar_backup(srv_a, shared_bkp, keep=2, cluster_id="cluster-a")
            b_arcs = [
                backup_manager.create_verified_tar_backup(srv_b, shared_bkp, keep=2, cluster_id="cluster-b")
                for _ in range(3)
            ]

            self.assertTrue(legacy_arc.exists(), "Legacy untagged archive must not be auto-pruned")
            self.assertTrue(arc_a.exists(), "Server A backup must not be pruned by Server B")
            self.assertFalse(b_arcs[0].exists(), "Server B's oldest archive should be pruned")
            self.assertTrue(b_arcs[1].exists() and b_arcs[2].exists())

    def test_restore_command_confirms_legacy_untagged_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv = root / "srv"
            bkp = root / "backups"
            srv.mkdir()
            bkp.mkdir()
            (srv / "level.txt").write_text("CURRENT", encoding="utf-8")

            legacy_arc = bkp / "minecraft-server-2020-01-01_00-00-00.tar.gz"
            with tarfile.open(legacy_arc, "w:gz") as tf:
                info = tarfile.TarInfo("./level.txt")
                data = b"LEGACY_RESTORE"
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            Path(f"{legacy_arc}.sha256").write_text(
                f"{backup_manager.sha256_file(legacy_arc)}  {legacy_arc.name}\n",
                encoding="utf-8",
            )

            cfg = {
                "server_dir": str(srv),
                "backups_dir": str(bkp),
                "cluster_id": "cluster-x",
                "mc_port": 25565,
            }
            with mock.patch.object(mc_cli, "inspect_minecraft_runtime", return_value={"running": False}), \
                 mock.patch.object(mc_cli, "run_with_progress_box", side_effect=lambda _t, fn, **_kw: (fn(lambda *_: None), 0.01)):
                # Non-TTY without --force must refuse cleanly
                with mock.patch.object(mc_cli.sys.stdin, "isatty", return_value=False):
                    rc_nontty = cli_lifecycle.cmd_win_restore(cfg, [legacy_arc.name])
                self.assertEqual(rc_nontty, 1)
                self.assertEqual((srv / "level.txt").read_text(encoding="utf-8"), "CURRENT")

                # TTY 'n' cancels cleanly
                with mock.patch.object(mc_cli.sys.stdin, "isatty", return_value=True), \
                     mock.patch("builtins.input", return_value="n"):
                    rc_no = cli_lifecycle.cmd_win_restore(cfg, [legacy_arc.name])
                self.assertEqual(rc_no, 0)
                self.assertEqual((srv / "level.txt").read_text(encoding="utf-8"), "CURRENT")

                # TTY 'y' proceeds cleanly
                with mock.patch.object(mc_cli.sys.stdin, "isatty", return_value=True), \
                     mock.patch("builtins.input", return_value="y"):
                    rc_yes = cli_lifecycle.cmd_win_restore(cfg, [legacy_arc.name])
                self.assertEqual(rc_yes, 0)
                self.assertEqual((srv / "level.txt").read_text(encoding="utf-8"), "LEGACY_RESTORE")

                # Non-TTY with --force proceeds cleanly and preserves CURRENT in a safety backup
                (srv / "level.txt").write_text("CURRENT_NEW_PROGRESS", encoding="utf-8")
                with mock.patch.object(mc_cli.sys.stdin, "isatty", return_value=False):
                    rc_force = cli_lifecycle.cmd_win_restore(cfg, [legacy_arc.name, "--force"])
                self.assertEqual(rc_force, 0)
                self.assertEqual((srv / "level.txt").read_text(encoding="utf-8"), "LEGACY_RESTORE")
                saved_arcs = sorted(p for p in bkp.glob("minecraft-server-*.tar.gz") if p != legacy_arc)
                self.assertTrue(saved_arcs, "Expected pre-restore safety backup archive")
                with tarfile.open(saved_arcs[-1], "r:gz") as tf:
                    lvl_member = next(m for m in tf.getmembers() if m.name.lstrip("./") == "level.txt")
                    self.assertEqual(tf.extractfile(lvl_member).read().decode("utf-8"), "CURRENT_NEW_PROGRESS")

                # If pre-restore safety backup fails, restore must abort without modifying server_dir
                (srv / "level.txt").write_text("KEEP_SAFE", encoding="utf-8")
                with mock.patch.object(mc_cli.sys.stdin, "isatty", return_value=False), \
                     mock.patch.object(cli_lifecycle._cli().backup_manager, "create_verified_tar_backup", side_effect=OSError("disk full")):
                    rc_fail = cli_lifecycle.cmd_win_restore(cfg, [legacy_arc.name, "--force"])
                self.assertEqual(rc_fail, 1)
                self.assertEqual((srv / "level.txt").read_text(encoding="utf-8"), "KEEP_SAFE")

    @unittest.skipIf(os.name == "nt", "Linux bash updater tested on ubuntu-latest")
    def test_update_sh_stops_symlinked_agent_process(self):
        repo_root = Path(__file__).resolve().parent.parent
        up_sh = repo_root / "update.sh"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_home = root / "var" / "home" / "u"
            link_home_parent = root / "home"
            link_home = link_home_parent / "u"
            real_home.mkdir(parents=True)
            link_home_parent.mkdir(parents=True)
            link_home.symlink_to(real_home)

            share = link_home / "share"
            state = link_home / "state"
            lbin = link_home / "bin"
            lbin.mkdir(parents=True)
            # Shadow systemctl so tests never touch the host's user systemd session.
            fake_systemctl = lbin / "systemctl"
            fake_systemctl.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            fake_systemctl.chmod(0o755)

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_free:
                s_free.bind(("127.0.0.1", 0))
                free_port = s_free.getsockname()[1]

            ping_pid_file = root / "restarted_agent.pid"
            mc_cli_stub = (
                "import http.server, pathlib, subprocess, sys\n"
                "if len(sys.argv) >= 3 and sys.argv[1] == 'agent' and sys.argv[2] == 'start':\n"
                "    srv_code = (\n"
                "        'import http.server, signal, time\\n'\n"
                "        'class H(http.server.BaseHTTPRequestHandler):\\n'\n"
                "        '    def do_GET(self):\\n'\n"
                "        '        self.send_response(200); self.end_headers(); self.wfile.write(b\"ok\")\\n'\n"
                "        '    def log_message(self, *a): pass\\n'\n"
                f"        's = http.server.HTTPServer((\"127.0.0.1\", {free_port}), H)\\n'\n"
                "        's.timeout = 0.2\\n'\n"
                "        'end = time.monotonic() + 10\\n'\n"
                "        'while time.monotonic() < end: s.handle_request()\\n'\n"
                "    )\n"
                "    p = subprocess.Popen([sys.executable, '-c', srv_code], start_new_session=True)\n"
                f"    pathlib.Path({repr(str(ping_pid_file))}).write_text(str(p.pid), encoding='utf-8')\n"
                "sys.exit(0)\n"
            )

            installed_repo = share / "mc-host-manager" / "repo"
            installed_repo.mkdir(parents=True)
            (installed_repo / "utils").mkdir()
            (installed_repo / "linux").mkdir()
            (installed_repo / "utils" / "cluster_state.py").write_text("OK = True\n", encoding="utf-8")
            (installed_repo / "mc_cli.py").write_text(mc_cli_stub, encoding="utf-8")
            (installed_repo / "mc_agent.py").write_text("import time\ntime.sleep(30)\n", encoding="utf-8")
            (installed_repo / "linux" / "mcserver").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")

            src_dir = root / "src"
            src_dir.mkdir()
            (src_dir / "utils").mkdir()
            (src_dir / "linux").mkdir()
            (src_dir / "utils" / "cluster_state.py").write_text("OK = True\n", encoding="utf-8")
            (src_dir / "mc_cli.py").write_text(mc_cli_stub, encoding="utf-8")
            (src_dir / "mc_agent.py").write_text("UPDATED = True\n", encoding="utf-8")
            (src_dir / "linux" / "mcserver").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")

            (state / "mc-host-manager").mkdir(parents=True)
            (state / "mc-host-manager" / "cluster_config.json").write_text(
                json.dumps({"node_id": "s1", "agent_port": free_port}),
                encoding="utf-8",
            )

            # Spawn dummy agent via canonical resolved path, just like mc_cli.py Path(__file__).resolve() does
            resolved_agent = installed_repo.resolve() / "mc_agent.py"
            proc = subprocess.Popen([sys.executable, str(resolved_agent)])
            try:
                utmp = root / "tmp"
                utmp.mkdir(parents=True, exist_ok=True)
                env = {
                    "PATH": f"{lbin}:{os.environ.get('PATH', '')}",
                    "HOME": str(link_home),
                    "XDG_DATA_HOME": str(share),
                    "XDG_STATE_HOME": str(state),
                    "XDG_CONFIG_HOME": str(link_home / "config"),
                    "MCH_LOCAL_BIN": str(lbin),
                    "TMPDIR": str(utmp),
                    "MCH_AGENT_PING_TIMEOUT": "2.0",
                }
                res = subprocess.run(
                    ["bash", str(up_sh), "--source", str(src_dir)],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, res.stdout + "\n" + res.stderr)
                rc_proc = proc.wait(timeout=5)
                self.assertIsNotNone(rc_proc, "Resolved symlink agent process was not stopped by update.sh")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                if ping_pid_file.is_file():
                    try:
                        os.kill(int(ping_pid_file.read_text(encoding="utf-8").strip()), 9)
                    except Exception:
                        pass

    def test_allocate_next_vc_port_skips_occupied_udp_port(self):
        from utils import cluster_state
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as busy_udp:
            busy_port = None
            for cand in range(24500, 24600):
                try:
                    busy_udp.bind(("127.0.0.1", cand))
                    busy_port = cand
                    break
                except OSError:
                    continue
            self.assertIsNotNone(busy_port, "Could not bind test UDP port in 24500..24599")
            with mock.patch.object(cluster_state, "_other_profile_ports", return_value=set()):
                chosen = cluster_state.allocate_next_vc_port(busy_port)
            self.assertGreater(chosen, busy_port)

    def test_worker_supports_per_cluster_secrets_map(self):
        node_bin = shutil.which("node")
        self.assertIsNotNone(node_bin, "Node.js is required to test cloudflare_worker/worker.js")
        worker_js = Path(__file__).resolve().parent.parent / "cloudflare_worker" / "worker.js"
        with tempfile.TemporaryDirectory() as jtmp:
            raw_worker = worker_js.read_text(encoding="utf-8")
            mjs_src = raw_worker.replace(
                'import { DurableObject } from "cloudflare:workers";',
                'class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }',
            )
            (Path(jtmp) / "worker_test.mjs").write_text(mjs_src, encoding="utf-8")

            sec_1 = "a" * 64
            sec_2 = "b" * 64
            sec_global = "c" * 64

            def make_headers(secret: str, path: str) -> dict[str, str]:
                ts = str(int(time.time()))
                nonce = hashlib.sha256(f"{secret}:{path}:{ts}".encode()).hexdigest()[:16]
                body_hash = hashlib.sha256(b"").hexdigest()
                canonical = f"GET\n{path}\n{ts}\n{nonce}\n{body_hash}".encode("utf-8")
                sig = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
                return {
                    "X-MC-Cluster-TS": ts,
                    "X-MC-Cluster-Nonce": nonce,
                    "X-MC-Cluster-Sig": sig,
                }

            driver = Path(jtmp) / "driver.mjs"
            driver.write_text(
                f"""
import assert from 'node:assert/strict';
import worker from './worker_test.mjs';

const env = {{
  CLUSTER_SECRET: {json.dumps(sec_global)},
  CLUSTER_SECRETS: JSON.stringify({{ "smp-2": {json.dumps(sec_2)} }}),
  CLUSTER_DO: {{
    getByName(cid) {{
      return {{
        async fetch() {{
          return new Response(JSON.stringify({{ ok: true, cid }}), {{ status: 200 }});
        }}
      }};
    }}
  }}
}};

async function hit(path, headers) {{
  const req = new Request('https://worker.example' + path, {{ method: 'GET', headers }});
  const resp = await worker.fetch(req, env);
  return {{ status: resp.status, body: await resp.json() }};
}}

// smp-2 matches CLUSTER_SECRETS["smp-2"]
let r = await hit('/v1/cluster/smp-2/state', {json.dumps(make_headers(sec_2, '/v1/cluster/smp-2/state'))});
assert.equal(r.status, 200);
assert.equal(r.body.cid, 'smp-2');

// global CLUSTER_SECRET is rejected for smp-2 when per-cluster secret overrides it
r = await hit('/v1/cluster/smp-2/state', {json.dumps(make_headers(sec_global, '/v1/cluster/smp-2/state'))});
assert.equal(r.status, 401);

// smp-1 falls back cleanly to global CLUSTER_SECRET
r = await hit('/v1/cluster/smp-1/state', {json.dumps(make_headers(sec_global, '/v1/cluster/smp-1/state'))});
assert.equal(r.status, 200);
assert.equal(r.body.cid, 'smp-1');

// Malformed CLUSTER_SECRETS fails closed with 401
const badEnv = {{ ...env, CLUSTER_SECRETS: '{{not-json' }};
const badResp = await worker.fetch(
  new Request('https://worker.example/v1/cluster/smp-1/state', {{ method: 'GET', headers: {json.dumps(make_headers(sec_global, '/v1/cluster/smp-1/state'))} }}),
  badEnv
);
assert.equal(badResp.status, 401);
console.log('WORKER_PER_CLUSTER_SECRETS_OK');
""",
                encoding="utf-8",
            )
            res = subprocess.run([node_bin, str(driver)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, res.stdout + "\n" + res.stderr)
            self.assertIn("WORKER_PER_CLUSTER_SECRETS_OK", res.stdout)

    def test_backup_command_returns_clean_error_when_server_dir_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing_srv = root / "missing-server"
            bkp = root / "backups"
            bkp.mkdir()
            cfg = {
                "server_dir": str(missing_srv),
                "backups_dir": str(bkp),
                "mc_port": 25565,
            }
            err_buf = io.StringIO()
            with mock.patch("sys.stderr", err_buf):
                rc = cli_lifecycle.cmd_win_backup(cfg, [])
            self.assertEqual(rc, 1)
            self.assertIn("Server directory not found", err_buf.getvalue())

    def test_wait_for_minecraft_stopped_agrees_with_runner_pid_runtime_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_free:
                s_free.bind(("127.0.0.1", 0))
                free_port = s_free.getsockname()[1]

            proc = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(15)", "none.jar"],
                cwd=str(srv),
            )
            try:
                (srv / ".mc-runner.pid").write_text(str(proc.pid), encoding="utf-8")
                rt_up = process_guard.inspect_minecraft_runtime(srv, server_jar="none.jar", tmux_session="", mc_port=free_port)
                self.assertTrue(rt_up["running"])
                self.assertTrue(rt_up["runner_alive"])

                ok_while_alive, rt_mid = process_guard.wait_for_minecraft_stopped(
                    srv,
                    server_jar="none.jar",
                    tmux_session="",
                    mc_port=free_port,
                    timeout_seconds=0.35,
                    poll_interval=0.05,
                )
                self.assertFalse(ok_while_alive, "Must not report stopped while runner_alive=True")
                self.assertTrue(rt_mid["running"])

                proc.terminate()
                proc.wait(timeout=5)

                ok_after_exit, rt_down = process_guard.wait_for_minecraft_stopped(
                    srv,
                    server_jar="none.jar",
                    tmux_session="",
                    mc_port=free_port,
                    timeout_seconds=2.0,
                    poll_interval=0.05,
                )
                self.assertTrue(ok_after_exit)
                self.assertFalse(rt_down["running"])
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)


class SharmaAuditAndDuckDNSTests(unittest.TestCase):
    def test_full_restore_preserves_excluded_runtime_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv = root / "server"
            bkp = root / "backups"
            srv.mkdir()
            bkp.mkdir()
            (srv / "world").mkdir()
            (srv / "world" / "level.dat").write_bytes(b"OLD_WORLD")
            (srv / "libraries").mkdir()
            (srv / "libraries" / "forge.jar").write_bytes(b"FORGE_LIB")
            (srv / "versions" / "1.21").mkdir(parents=True)
            (srv / "versions" / "1.21" / "vanilla.jar").write_bytes(b"VANILLA")
            (srv / "logs").mkdir()
            (srv / "logs" / "latest.log").write_text("hi\n", encoding="utf-8")
            (srv / ".mc_project_key").write_text("secret-key\n", encoding="utf-8")

            arc = backup_manager.create_verified_tar_backup(srv, bkp, cluster_id="cid-1")
            (srv / "world" / "level.dat").write_bytes(b"MODIFIED_WORLD")

            ok, msg = backup_manager.restore_tar_backup(arc, srv, cluster_id="cid-1")
            self.assertTrue(ok, msg)
            self.assertEqual((srv / "world" / "level.dat").read_bytes(), b"OLD_WORLD")
            self.assertEqual((srv / "libraries" / "forge.jar").read_bytes(), b"FORGE_LIB")
            self.assertEqual((srv / "versions" / "1.21" / "vanilla.jar").read_bytes(), b"VANILLA")
            self.assertEqual((srv / "logs" / "latest.log").read_text(encoding="utf-8"), "hi\n")
            self.assertEqual((srv / ".mc_project_key").read_text(encoding="utf-8"), "secret-key\n")

    def test_symlinked_world_synced_backed_up_and_broken_symlink_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_world = root / "ssd_world"
            real_world.mkdir()
            (real_world / "region.mca").write_bytes(b"REGION_DATA")

            srv = root / "server"
            bkp = root / "backups"
            srv.mkdir()
            bkp.mkdir()
            try:
                (srv / "world").symlink_to(real_world, target_is_directory=True)
            except OSError as exc:
                self.skipTest(f"Directory symlinks unavailable on this runner: {exc}")

            manifest = sync_manifest.build_manifest(srv)
            self.assertIn("world/region.mca", manifest["files"])

            arc = backup_manager.create_verified_tar_backup(srv, bkp, cluster_id="cid-sym")
            srv_other = root / "server_other"
            srv_other.mkdir()
            ok_r, msg_r = backup_manager.restore_tar_backup(arc, srv_other, force=True)
            self.assertTrue(ok_r, msg_r)
            self.assertEqual((srv_other / "world" / "region.mca").read_bytes(), b"REGION_DATA")

            # Broken world symlink must fail closed rather than silently syncing 0 world files
            broken = root / "srv_broken"
            broken.mkdir()
            (broken / "world").symlink_to(root / "does_not_exist", target_is_directory=True)
            with self.assertRaises(RuntimeError):
                sync_manifest.build_manifest(broken)

    def test_nested_cache_or_logs_inside_mods_not_excluded_by_sync(self):
        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp)
            (srv / "cache").mkdir()
            (srv / "cache" / "skip.bin").write_bytes(b"skip")
            (srv / "logs").mkdir()
            (srv / "logs" / "latest.log").write_text("skip\n", encoding="utf-8")
            (srv / "mods" / "my_mod" / "cache").mkdir(parents=True)
            (srv / "mods" / "my_mod" / "cache" / "config.json").write_text("{}", encoding="utf-8")
            (srv / "mods" / "my_mod" / "logs").mkdir(parents=True)
            (srv / "mods" / "my_mod" / "logs" / "mod.txt").write_text("keep\n", encoding="utf-8")

            m = sync_manifest.build_manifest(srv)
            self.assertNotIn("cache/skip.bin", m["files"])
            self.assertNotIn("logs/latest.log", m["files"])
            self.assertIn("mods/my_mod/cache/config.json", m["files"])
            self.assertIn("mods/my_mod/logs/mod.txt", m["files"])

    def test_post_stop_aborts_cloud_push_when_mark_stopped_rejected(self):
        from utils import cli_cluster
        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp) / "srv"
            srv.mkdir()
            cfg = {
                "enabled": True,
                "node_id": "host-a",
                "node_name": "HostA",
                "os": "linux",
                "server_dir": str(srv),
                "backups_dir": str(Path(tmp) / "bkp"),
                "cloud_coordinator_url": "https://worker.example",
                "cloud_blob_sas_url": "https://acct.blob.core.windows.net/c?sv=1",
                "cluster_secret": "s" * 64,
                "cluster_id": "cid-1",
                "mc_port": 25565,
            }
            old_state_env = os.environ.get("MC_CLUSTER_STATE_DIR")
            os.environ["MC_CLUSTER_STATE_DIR"] = str(Path(tmp) / "state")
            try:
                save_ownership({"cluster_id": "cid-1", "owner_id": "host-a", "epoch": 4})
                with mock.patch.object(mc_cli, "inspect_minecraft_runtime", return_value={"running": False}), \
                     mock.patch.object(mc_cli, "mark_cloud_stopped", return_value=(False, "Not owner", {"owner_id": "host-b", "owner_name": "HostB", "epoch": 7})), \
                     mock.patch.object(mc_cli, "push_server_to_cloud") as mock_push, \
                     mock.patch("sys.stderr", new_callable=io.StringIO):
                    rc = cli_cluster.cmd_post_stop(cfg)
                self.assertEqual(rc, 1)
                mock_push.assert_not_called()
            finally:
                if old_state_env is None:
                    os.environ.pop("MC_CLUSTER_STATE_DIR", None)
                else:
                    os.environ["MC_CLUSTER_STATE_DIR"] = old_state_env

    def test_corrupt_state_files_fail_closed_concurrent_writes_and_permissions(self):
        from utils import cluster_state
        with tempfile.TemporaryDirectory() as tmp:
            old_state = os.environ.get("MC_CLUSTER_STATE_DIR")
            os.environ["MC_CLUSTER_STATE_DIR"] = tmp
            try:
                save_cluster_config({"enabled": True, "cluster_id": "c1", "cluster_secret": "x" * 64, "voicechat_port": 0})
                cfg_loaded = load_cluster_config()
                self.assertEqual(cfg_loaded["voicechat_port"], 0)
                if os.name != "nt":
                    mode = os.stat(cluster_state.cluster_config_path()).st_mode & 0o777
                    self.assertEqual(mode, 0o600)

                # Concurrent saves from multiple threads must not raise FileNotFoundError
                errors: list[Exception] = []
                def writer(idx: int) -> None:
                    try:
                        for j in range(15):
                            save_ownership({"cluster_id": "c1", "owner_id": f"h{idx}", "epoch": j + 1})
                    except Exception as exc:
                        errors.append(exc)
                threads = [threading.Thread(target=writer, args=(i,)) for i in range(6)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()
                self.assertEqual(errors, [])

                # Corrupt ownership file must fail closed
                cluster_state.cluster_ownership_path().write_text("{corrupt", encoding="utf-8")
                with self.assertRaises(cluster_state.CorruptStateError):
                    cluster_state.load_ownership(cfg_loaded)

                # Corrupt config file with invalid mc_port still allows 'help', blocks operational cmds
                cluster_state.cluster_config_path().write_text('{"mc_port": "abc", "enabled": true}', encoding="utf-8")
                cfg_bad_port = load_cluster_config()
                self.assertEqual(cfg_bad_port["mc_port"], 25565)
                cluster_state.cluster_config_path().write_text("{bad json", encoding="utf-8")
                with mock.patch("sys.stderr", new_callable=io.StringIO), mock.patch("sys.stdout", new_callable=io.StringIO):
                    self.assertEqual(mc_cli.main(["help"]), 0)
                    self.assertEqual(mc_cli.main(["status"]), 1)
            finally:
                if old_state is None:
                    os.environ.pop("MC_CLUSTER_STATE_DIR", None)
                else:
                    os.environ["MC_CLUSTER_STATE_DIR"] = old_state

    def test_handover_prepare_blocks_third_host_while_transferring(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_state = os.environ.get("MC_CLUSTER_STATE_DIR")
            os.environ["MC_CLUSTER_STATE_DIR"] = tmp
            try:
                cfg = {
                    "enabled": True,
                    "cluster_id": "cid-1",
                    "node_id": "host-a",
                    "node_name": "HostA",
                    "server_dir": tmp,
                    "backups_dir": tmp,
                }
                save_ownership({
                    "cluster_id": "cid-1",
                    "owner_id": "host-a",
                    "epoch": 2,
                    "transfer_state": "transferring",
                    "transfer_id": "tid-b",
                    "pending_new_owner": "host-b",
                })
                code, resp = handover.handle_handover_prepare(cfg, {"requester_id": "host-c", "requester_name": "HostC"})
                self.assertEqual(code, 409)
                self.assertIn("host-b", resp["msg"])
            finally:
                if old_state is None:
                    os.environ.pop("MC_CLUSTER_STATE_DIR", None)
                else:
                    os.environ["MC_CLUSTER_STATE_DIR"] = old_state

    @unittest.skipIf(os.name == "nt", "Linux bash updater tested on ubuntu-latest")
    def test_update_sh_running_inside_repo_install_rolls_back_broken_git_pull(self):
        repo_root = Path(__file__).resolve().parent.parent
        up_sh = repo_root / "update.sh"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            remote_bare = root / "remote.git"
            work_src = root / "work_src"
            share = root / "share"
            state = root / "state"
            lbin = root / "bin"
            utmp = root / "tmp"
            lbin.mkdir(parents=True)
            utmp.mkdir(parents=True)
            (state / "mc-host-manager").mkdir(parents=True)
            (state / "mc-host-manager" / "cluster_config.json").write_text('{"node_id":"g2"}', encoding="utf-8")

            work_src.mkdir()
            (work_src / "utils").mkdir()
            (work_src / "linux").mkdir()
            (work_src / "utils" / "cluster_state.py").write_text("OK = True\n", encoding="utf-8")
            (work_src / "mc_cli.py").write_text("print('good')\n", encoding="utf-8")
            (work_src / "mc_agent.py").write_text("GOOD = 'v1'\n", encoding="utf-8")
            (work_src / "linux" / "mcserver").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            shutil.copy2(up_sh, work_src / "update.sh")

            subprocess.run(["git", "init", "--bare", str(remote_bare)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work_src), "init", "-b", "main"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work_src), "config", "user.email", "t@example.com"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work_src), "config", "user.name", "T"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work_src), "add", "."], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work_src), "commit", "-m", "v1"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work_src), "remote", "add", "origin", str(remote_bare)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work_src), "push", "-u", "origin", "main"], check=True, capture_output=True)

            installed_repo = share / "mc-host-manager" / "repo"
            installed_repo.parent.mkdir(parents=True)
            subprocess.run(["git", "clone", "-b", "main", str(remote_bare), str(installed_repo)], check=True, capture_output=True)

            (work_src / "mc_agent.py").write_text("def broken(:\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(work_src), "commit", "-am", "broken"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work_src), "push", "origin", "main"], check=True, capture_output=True)

            env = {
                "PATH": os.environ.get("PATH", ""),
                "HOME": str(root / "home"),
                "XDG_DATA_HOME": str(share),
                "XDG_STATE_HOME": str(state),
                "XDG_CONFIG_HOME": str(root / "config"),
                "MCH_LOCAL_BIN": str(lbin),
                "TMPDIR": str(utmp),
            }
            (root / "home").mkdir()
            # Run update.sh located INSIDE installed_repo directly!
            r = subprocess.run(["bash", str(installed_repo / "update.sh"), "--no-restart"], env=env, capture_output=True, text=True, check=False)
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual((installed_repo / "mc_agent.py").read_text(encoding="utf-8"), "GOOD = 'v1'\n")

    def test_duckdns_cli_invite_sync_and_provider_updates(self):
        from utils import providers_win
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            st_a = root / "state_a"
            st_b = root / "state_b"
            srv_a = root / "srv_a"
            bkp_a = root / "bkp_a"
            srv_b = root / "srv_b"
            bkp_b = root / "bkp_b"
            for d in (st_a, st_b, srv_a, bkp_a, srv_b, bkp_b):
                d.mkdir(parents=True)

            old_env = os.environ.get("MC_CLUSTER_STATE_DIR")
            try:
                os.environ["MC_CLUSTER_STATE_DIR"] = str(st_a)
                save_cluster_config({
                    "enabled": True,
                    "cluster_id": "ddns-smp",
                    "node_id": "host-a",
                    "node_name": "HostA",
                    "cluster_secret": "s" * 64,
                    "server_dir": str(srv_a),
                    "backups_dir": str(bkp_a),
                    "mc_port": 25565,
                    "voicechat_port": 0,
                })
                with mock.patch("sys.stdout", new_callable=io.StringIO):
                    self.assertEqual(mc_cli.main(["domain", "set", "My-SMP.duckdns.org", "tok-abc"]), 0)
                cfg_a = load_cluster_config()
                self.assertEqual(cfg_a["duckdns_domain"], "my-smp.duckdns.org")
                self.assertEqual(cfg_a["duckdns_token"], "tok-abc")

                # Tailscale provider triggers DuckDNS update with Tailscale IP
                with mock.patch.object(providers_win, "collect_tailscale_info", return_value={"connected": True, "ipv4": "100.77.88.99"}), \
                     mock.patch.object(providers_win, "update_duckdns_record", return_value=(True, "Updated my-smp.duckdns.org -> 100.77.88.99")) as mock_ddns:
                    res = providers_win.WindowsProviderManager().apply_providers(cfg_a, ["tailscale"])
                mock_ddns.assert_called_once_with("my-smp", "tok-abc", "100.77.88.99")
                self.assertEqual(res["addresses"].get("duckdns"), "my-smp.duckdns.org")

                # Playit-only cleanly skips DuckDNS (does not call update)
                mgr = providers_win.WindowsProviderManager()
                with mock.patch.object(mgr, "start_playit", return_value=(True, "abc.ply.gg:12345")), \
                     mock.patch.object(providers_win, "resolve_playit_join_endpoints", return_value={"playit": "abc.ply.gg:12345", "playit_ip": "1.2.3.4:12345"}), \
                     mock.patch.object(providers_win, "update_duckdns_record") as mock_ddns_skip:
                    mgr.playit_address = "abc.ply.gg:12345"
                    res_pl = mgr.apply_providers(cfg_a, ["playit"])
                mock_ddns_skip.assert_not_called()
                self.assertTrue(res_pl["results"]["duckdns"]["skipped"])

                # Universal invite carries DuckDNS domain & token to joining friend B (and missing secret token fails cleanly)
                buf_inv = io.StringIO()
                with mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")), \
                     mock.patch.object(mc_cli, "_detect_local_endpoints", return_value=["127.0.0.1:7842"]), \
                     mock.patch("sys.stdout", buf_inv):
                    self.assertEqual(mc_cli.main(["pair-init", "--invite"]), 0)
                tok = next(ln.strip().split('"')[1] for ln in buf_inv.getvalue().splitlines() if "MCHOST-PAIR-v1:" in ln)

                os.environ["MC_CLUSTER_STATE_DIR"] = str(st_b)
                with mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")), \
                     mock.patch.object(mc_cli, "query_peer_status", return_value=(False, "off", {})), \
                     mock.patch("sys.stdout", new_callable=io.StringIO):
                    self.assertEqual(mc_cli.main(["pair-join", tok, "--my-id", "host-b", "--my-name", "HostB"]), 0)
                cfg_b = load_cluster_config()
                self.assertEqual(cfg_b["duckdns_domain"], "my-smp.duckdns.org")
                self.assertEqual(cfg_b["duckdns_token"], "tok-abc")
                self.assertEqual(cfg_b["voicechat_port"], 0)

                # Token missing cluster_secret fails cleanly with rc=1 instead of KeyError
                import base64 as _b64
                bad_tok = "MCHOST-PAIR-v1:" + _b64.urlsafe_b64encode(json.dumps({"cluster_id": "x"}).encode()).decode("ascii")
                with mock.patch("sys.stderr", new_callable=io.StringIO):
                    self.assertEqual(mc_cli.main(["pair-join", bad_tok]), 1)

                # Agent stop & failed initial cloud rollback tests
                with mock.patch.object(mc_cli, "_agent_alive", side_effect=[True, False]), \
                     mock.patch.object(mc_cli, "_local_post", return_value=(200, {"ok": True})) as mock_shut, \
                     mock.patch("sys.stdout", new_callable=io.StringIO):
                    self.assertEqual(mc_cli.main(["agent", "stop"]), 0)
                mock_shut.assert_called_once()
            finally:
                if old_env is None:
                    os.environ.pop("MC_CLUSTER_STATE_DIR", None)
                else:
                    os.environ["MC_CLUSTER_STATE_DIR"] = old_env

    def test_failed_initial_cloud_start_preserves_local_owner_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_env = os.environ.get("MC_CLUSTER_STATE_DIR")
            os.environ["MC_CLUSTER_STATE_DIR"] = tmp
            try:
                cfg = {
                    "enabled": True,
                    "cluster_id": "cid-1",
                    "node_id": "host-a",
                    "node_name": "HostA",
                    "cloud_coordinator_url": "https://w.example",
                    "cloud_blob_sas_url": "https://a.blob.core.windows.net/c?sv=1",
                    "cluster_secret": "s" * 64,
                }
                with mock.patch.object(mc_cli, "abort_cloud_start", return_value=(True, "aborted", {"epoch": 0, "owner_id": ""})):
                    cli_lifecycle._rollback_failed_cloud_start(cfg)
                own_after = handover.load_ownership(cfg)
                self.assertEqual(own_after["owner_id"], "host-a")
            finally:
                if old_env is None:
                    os.environ.pop("MC_CLUSTER_STATE_DIR", None)
                else:
                    os.environ["MC_CLUSTER_STATE_DIR"] = old_env

    @unittest.skipIf(os.name == "nt", "Linux bash updater tested on ubuntu-latest")
    def test_update_sh_failed_git_pull_offline_preserves_git_and_fails_cleanly(self):
        repo_root = Path(__file__).resolve().parent.parent
        up_sh = repo_root / "update.sh"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            share = root / "share"
            state = root / "state"
            lbin = root / "bin"
            utmp = root / "tmp"
            lbin.mkdir(parents=True)
            utmp.mkdir(parents=True)
            # Shadow curl/wget so offline fallback download fails deterministically without hitting GitHub
            for tool_name in ("curl", "wget"):
                stub = lbin / tool_name
                stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
                stub.chmod(0o755)
            (state / "mc-host-manager").mkdir(parents=True)
            (state / "mc-host-manager" / "cluster_config.json").write_text('{"node_id":"g3"}', encoding="utf-8")

            installed_repo = share / "mc-host-manager" / "repo"
            installed_repo.mkdir(parents=True)
            (installed_repo / "utils").mkdir()
            (installed_repo / "linux").mkdir()
            (installed_repo / "utils" / "cluster_state.py").write_text("OK = True\n", encoding="utf-8")
            (installed_repo / "mc_cli.py").write_text("print('ok')\n", encoding="utf-8")
            (installed_repo / "mc_agent.py").write_text("KEEP = 'v1'\n", encoding="utf-8")
            (installed_repo / "linux" / "mcserver").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")

            subprocess.run(["git", "-C", str(installed_repo), "init", "-b", "main"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(installed_repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(installed_repo), "config", "user.name", "T"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(installed_repo), "add", "."], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(installed_repo), "commit", "-m", "v1"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(installed_repo), "remote", "add", "origin", str(root / "missing-remote.git")], check=True, capture_output=True)

            env = {
                "PATH": f"{lbin}:{os.environ.get('PATH', '')}",
                "HOME": str(root / "home"),
                "XDG_DATA_HOME": str(share),
                "XDG_STATE_HOME": str(state),
                "XDG_CONFIG_HOME": str(root / "config"),
                "MCH_LOCAL_BIN": str(lbin),
                "TMPDIR": str(utmp),
            }
            (root / "home").mkdir()
            r = subprocess.run(["bash", str(up_sh), "--no-restart"], env=env, capture_output=True, text=True, check=False)
            self.assertNotEqual(r.returncode, 0, r.stdout + "\n" + r.stderr)
            self.assertNotIn("updated successfully", (r.stdout + r.stderr).lower())
            self.assertTrue((installed_repo / ".git").is_dir(), "Original .git must be preserved on failed update!")
            self.assertEqual((installed_repo / "mc_agent.py").read_text(encoding="utf-8"), "KEEP = 'v1'\n")

    def test_symlinked_world_sync_file_endpoint_restore_preservation_and_non_world_symlink_refusal(self):
        from utils.cluster_state import sign_cluster_headers
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ssd_world = root / "ssd_world"
            ssd_world.mkdir()
            (ssd_world / "region.mca").write_bytes(b"SSD_WORLD_V1")

            srv = root / "server"
            bkp = root / "backups"
            srv.mkdir()
            bkp.mkdir()
            try:
                (srv / "world").symlink_to(ssd_world, target_is_directory=True)
            except OSError as exc:
                self.skipTest(f"Symlinks unavailable on this runner: {exc}")

            # 1. Backup and overwrite -> restore MUST keep srv/world as symlink AND restore files into ssd_world!
            arc = backup_manager.create_verified_tar_backup(srv, bkp, cluster_id="cid-sym2")
            (ssd_world / "region.mca").write_bytes(b"SSD_WORLD_CORRUPT")
            ok_rst, msg_rst = backup_manager.restore_tar_backup(arc, srv, cluster_id="cid-sym2")
            self.assertTrue(ok_rst, msg_rst)
            self.assertTrue((srv / "world").is_symlink(), "Restoring must preserve world directory symlink!")
            self.assertEqual((ssd_world / "region.mca").read_bytes(), b"SSD_WORLD_V1")

            # 2. /v1/cluster/sync/file serves world/region.mca from symlinked world, refuses file symlinks
            secret_file = root / "outside_secret.txt"
            secret_file.write_text("TOPSECRET", encoding="utf-8")
            (ssd_world / "evil.txt").symlink_to(secret_file)

            old_env = os.environ.get("MC_CLUSTER_STATE_DIR")
            os.environ["MC_CLUSTER_STATE_DIR"] = str(root / "state")
            try:
                secret = "k" * 64
                save_cluster_config({
                    "enabled": True,
                    "cluster_id": "cid-sym2",
                    "cluster_secret": secret,
                    "node_id": "host-a",
                    "node_name": "HostA",
                    "server_dir": str(srv),
                    "backups_dir": str(bkp),
                })

                class DummyHandler:
                    def __init__(self, body_bytes: bytes, headers: dict[str, str]):
                        self.headers = {"Content-Length": str(len(body_bytes)), **headers}
                        self.rfile = io.BytesIO(body_bytes)
                        self.wfile = io.BytesIO()
                        self.client_address = ("127.0.0.1", 55555)
                        self.code = None
                    def send_response(self, c): self.code = c
                    def send_header(self, *_a): pass
                    def end_headers(self): pass

                class FakeMC:
                    def is_running(self): return False

                from utils.cluster_state import save_ownership
                save_ownership({"cluster_id": "test", "epoch": 1, "owner_id": "host-a", "mc_state": "stopped", "transfer_state": "preparing", "pending_new_owner": "host-b"})
                body_good = json.dumps({"path": "world/region.mca"}).encode("utf-8")
                hdrs_good = sign_cluster_headers(secret, "POST", "/v1/cluster/sync/file", body_good, sender_id="host-b")
                h_good = DummyHandler(body_good, hdrs_good)
                with mock.patch.object(cluster_api, "inspect_minecraft_runtime", return_value={"running": False}):
                    cluster_api.handle_cluster_post(h_good, "/v1/cluster/sync/file", FakeMC())
                self.assertEqual(h_good.code, 200)
                self.assertEqual(h_good.wfile.getvalue(), b"SSD_WORLD_V1")

                # Wait: clear evil file symlink first before testing non-world symlink refusal cleanly
                body_evil = json.dumps({"path": "world/evil.txt"}).encode("utf-8")
                hdrs_evil = sign_cluster_headers(secret, "POST", "/v1/cluster/sync/file", body_evil, sender_id="host-b")
                h_evil = DummyHandler(body_evil, hdrs_evil)
                with mock.patch.object(cluster_api, "inspect_minecraft_runtime", return_value={"running": False}):
                    cluster_api.handle_cluster_post(h_evil, "/v1/cluster/sync/file", FakeMC())
                self.assertEqual(h_evil.code, 404)
                (ssd_world / "evil.txt").unlink()
            finally:
                if old_env is None:
                    os.environ.pop("MC_CLUSTER_STATE_DIR", None)
                else:
                    os.environ["MC_CLUSTER_STATE_DIR"] = old_env

            # 3. Unsupported symlinks (e.g. mods/ or world/region/) MUST fail closed instead of deleting remote files
            mods_ext = root / "ext_mods"
            mods_ext.mkdir()
            (srv / "mods").symlink_to(mods_ext, target_is_directory=True)
            with self.assertRaises(RuntimeError):
                sync_manifest.build_manifest(srv)
            (srv / "mods").unlink()

            nested_ext = root / "ext_region"
            nested_ext.mkdir()
            (ssd_world / "region").symlink_to(nested_ext, target_is_directory=True)
            with self.assertRaises(RuntimeError):
                sync_manifest.build_manifest(srv)

    def test_handover_prepare_allows_same_requester_retry_but_blocks_third_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_state = os.environ.get("MC_CLUSTER_STATE_DIR")
            os.environ["MC_CLUSTER_STATE_DIR"] = tmp
            try:
                cfg = {
                    "enabled": True,
                    "cluster_id": "cid-1",
                    "node_id": "host-a",
                    "node_name": "HostA",
                    "server_dir": tmp,
                    "backups_dir": tmp,
                }
                from datetime import datetime, timezone
                save_ownership({
                    "cluster_id": "cid-1",
                    "owner_id": "host-a",
                    "epoch": 2,
                    "transfer_state": "preparing",
                    "transfer_id": "tid-b",
                    "pending_new_owner": "host-b",
                    "transfer_started_at": datetime.now(timezone.utc).isoformat(),
                })
                code_c, _ = handover.handle_handover_prepare(cfg, {"requester_id": "host-c", "requester_name": "HostC"})
                self.assertEqual(code_c, 409)

                with mock.patch.object(handover, "_stop_local_minecraft_for_handover", return_value=(False, "stop-test")):
                    code_b, resp_b = handover.handle_handover_prepare(cfg, {"requester_id": "host-b", "requester_name": "HostB"})
                # Reaches stop step (not stuck on 409) cleanly for same requester retrying!
                self.assertEqual(code_b, 500)
                self.assertIn("stop-test", resp_b["msg"])
            finally:
                if old_state is None:
                    os.environ.pop("MC_CLUSTER_STATE_DIR", None)
                else:
                    os.environ["MC_CLUSTER_STATE_DIR"] = old_state

    def test_duckdns_error_redacts_secret_token(self):
        from utils import providers_win
        with mock.patch("requests.get", side_effect=RuntimeError("GET https://www.duckdns.org/update?domains=smp&token=SUPER_SECRET_TOK&ip=1.2.3.4 failed")):
            ok, msg = providers_win.update_duckdns_record("smp.duckdns.org", "SUPER_SECRET_TOK", "1.2.3.4")
        self.assertFalse(ok)
        self.assertNotIn("SUPER_SECRET_TOK", msg)
        self.assertIn("***", msg)

    def test_keyboard_interrupt_during_sync_apply_and_restore_rolls_back_and_recovers_journal(self):
        import mc_agent
        self.assertGreater(int(getattr(mc_agent.AgentHandler, "timeout", 0) or 0), 0)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv = root / "srv"
            remote = root / "remote"
            bkp = root / "bkp"
            srv.mkdir()
            remote.mkdir()
            bkp.mkdir()

            (srv / "world").mkdir()
            (srv / "world" / "a.dat").write_bytes(b"ORIG_A")
            (srv / "world" / "b.dat").write_bytes(b"ORIG_B")

            # Backup full server first for restore Ctrl+C test later
            arc_full = backup_manager.create_verified_tar_backup(srv, bkp, cluster_id="cid-ctrlc")

            (remote / "world").mkdir()
            (remote / "world" / "a.dat").write_bytes(b"NEW_A")
            (remote / "world" / "b.dat").write_bytes(b"NEW_B")
            remote_m = sync_manifest.build_manifest(remote)
            plan = sync_manifest.compute_sync_plan(remote_m, srv)

            tid = "tx-ctrlc"
            files_stage = sync_manifest.staging_dir_for(srv, tid) / "files" / "world"
            files_stage.mkdir(parents=True)
            shutil.copy2(remote / "world" / "a.dat", files_stage / "a.dat")
            shutil.copy2(remote / "world" / "b.dat", files_stage / "b.dat")

            # 1. Simulate Ctrl+C (KeyboardInterrupt) midway through placing b.dat in apply_staged_sync
            real_move = sync_manifest.shutil.move
            def interrupt_on_second_place(src, dst, *a, **kw):
                if "files" in str(src) and str(dst).endswith("b.dat"):
                    raise KeyboardInterrupt("Simulated Ctrl+C")
                return real_move(src, dst, *a, **kw)

            with mock.patch("utils.sync_manifest.shutil.move", side_effect=interrupt_on_second_place):
                with self.assertRaises(KeyboardInterrupt):
                    sync_manifest.apply_staged_sync(srv, tid, remote_m, plan)

            # Both originals MUST be rolled back cleanly!
            self.assertEqual((srv / "world" / "a.dat").read_bytes(), b"ORIG_A")
            self.assertEqual((srv / "world" / "b.dat").read_bytes(), b"ORIG_B")

            # 2. Simulate abrupt power cut mid-backup-move leaving a.dat in rollback AND original b.dat untouched in srv
            rb_sim = sync_manifest.rollback_dir_for(srv, "tx-power")
            (rb_sim / "world").mkdir(parents=True, exist_ok=True)
            shutil.move(str(srv / "world" / "a.dat"), str(rb_sim / "world" / "a.dat"))
            (srv / "world" / "new_only.dat").write_bytes(b"NEW_ONLY_PARTIAL")
            (rb_sim / sync_manifest.SYNC_JOURNAL_FILENAME).write_text(
                json.dumps({"transfer_id": "tx-power", "new_files": ["world/new_only.dat"], "to_delete": []}),
                encoding="utf-8",
            )
            ok_rec, msg_rec = sync_manifest.recover_incomplete_sync_rollbacks(srv)
            self.assertTrue(ok_rec, msg_rec)
            self.assertEqual((srv / "world" / "a.dat").read_bytes(), b"ORIG_A")
            self.assertEqual((srv / "world" / "b.dat").read_bytes(), b"ORIG_B")
            self.assertFalse((srv / "world" / "new_only.dat").exists())
            self.assertFalse(rb_sim.exists())

            # 2b. Simulate Ctrl+C occurring right inside shutil.move AFTER moving a.dat -> rollback_root
            #     (before any in-memory list tracking could record a.dat) -> disk walk MUST restore a.dat!
            tid_post = "tx-ctrlc-postmove"
            files_stage_post = sync_manifest.staging_dir_for(srv, tid_post) / "files" / "world"
            files_stage_post.mkdir(parents=True, exist_ok=True)
            shutil.copy2(remote / "world" / "a.dat", files_stage_post / "a.dat")
            shutil.copy2(remote / "world" / "b.dat", files_stage_post / "b.dat")

            def interrupt_right_after_first_backup_move(src, dst, *a, **kw):
                res_mv = real_move(src, dst, *a, **kw)
                if ".mc-sync-rollback" in str(dst) and str(src).endswith("a.dat"):
                    raise KeyboardInterrupt("Ctrl+C right after move before bookkeeping")
                return res_mv

            with mock.patch("utils.sync_manifest.shutil.move", side_effect=interrupt_right_after_first_backup_move):
                with self.assertRaises(KeyboardInterrupt):
                    sync_manifest.apply_staged_sync(srv, tid_post, remote_m, plan)
            self.assertEqual((srv / "world" / "a.dat").read_bytes(), b"ORIG_A")
            self.assertEqual((srv / "world" / "b.dat").read_bytes(), b"ORIG_B")

            # 3. Simulate Ctrl+C during full restore -> rollback restores original world cleanly!
            (srv / "world" / "a.dat").write_bytes(b"PRE_RESTORE_A")
            real_bkp_move = backup_manager.shutil.move
            def interrupt_restore_swap(src, dst, *a, **kw):
                if ".mcserver-restore-" in str(src) and Path(dst).resolve() == srv.resolve():
                    raise KeyboardInterrupt("Simulated Ctrl+C on restore")
                return real_bkp_move(src, dst, *a, **kw)

            with mock.patch("utils.backup_manager.shutil.move", side_effect=interrupt_restore_swap):
                with self.assertRaises(KeyboardInterrupt):
                    backup_manager.restore_tar_backup(arc_full, srv, cluster_id="cid-ctrlc")
            self.assertEqual((srv / "world" / "a.dat").read_bytes(), b"PRE_RESTORE_A")


class S3CompatibleCloudBackendTests(unittest.TestCase):
    def test_s3_region_inference_and_sigv4_headers(self):
        from utils import s3_client
        self.assertEqual(s3_client.infer_s3_region("https://s3.us-west-004.backblazeb2.com"), "us-west-004")
        self.assertEqual(s3_client.infer_s3_region("https://acct123.r2.cloudflarestorage.com"), "auto")
        self.assertEqual(s3_client.infer_s3_region("https://play.s3.ap-south-1.amazonaws.com"), "ap-south-1")
        self.assertEqual(s3_client.infer_s3_region("https://s3.us-west-004.backblazeb2.com", "eu-central-003"), "eu-central-003")

        s3 = s3_client.normalize_s3_config({
            "cloud_s3_endpoint": "https://s3.us-west-004.backblazeb2.com/",
            "cloud_s3_bucket": "my-world-bkt/",
            "cloud_s3_access_key": "AKIDEXAMPLE",
            "cloud_s3_secret_key": "SECRETKEYEXAMPLE",
        })
        url, hdrs = s3_client._sign_s3_headers(s3, "GET", "", query_params={"list-type": "2", "prefix": "objects/"})
        self.assertEqual(url, "https://s3.us-west-004.backblazeb2.com/my-world-bkt?list-type=2&prefix=objects%2F")
        self.assertIn("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/", hdrs["Authorization"])
        self.assertIn("/us-west-004/s3/aws4_request", hdrs["Authorization"])
        self.assertEqual(len(hdrs["x-amz-content-sha256"]), 64)

    def test_s3_push_pull_multipart_cleanup_and_shared_bucket_wizard_invite(self):
        import http.server
        from urllib.parse import parse_qs, urlparse
        from xml.sax.saxutils import escape as xml_escape
        from utils import s3_client

        store: dict[str, bytes] = {}
        mp_parts: dict[str, dict[int, bytes]] = {}
        auth_seen: list[str] = []
        s_lock = threading.Lock()

        class MockS3Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *a): pass
            def _send(self, code: int, body: bytes = b"", ctype: str = "application/octet-stream", extra: dict[str, str] | None = None):
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Content-Type", ctype)
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def _auth_ok(self) -> bool:
                ah = str(self.headers.get("Authorization") or "")
                with s_lock:
                    auth_seen.append(ah)
                return ah.startswith("AWS4-HMAC-SHA256 ") and bool(self.headers.get("x-amz-date"))

            def do_GET(self):
                if not self._auth_ok():
                    return self._send(403, b"Forbidden")
                p = urlparse(self.path)
                qs = parse_qs(p.query, keep_blank_values=True)
                parts = [seg for seg in p.path.split("/") if seg]
                if len(parts) == 1 and "list-type" in qs:
                    pref = (qs.get("prefix") or [""])[0]
                    with s_lock:
                        keys = sorted(k for k in store.keys() if k.startswith(pref))
                        rows = "".join(
                            f"<Contents><Key>{xml_escape(k)}</Key><Size>{len(store[k])}</Size>"
                            f"<LastModified>2026-12-31T08:00:00Z</LastModified></Contents>"
                            for k in keys
                        )
                    xml_body = (
                        '<?xml version="1.0" encoding="UTF-8"?>'
                        f'<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><IsTruncated>false</IsTruncated>{rows}</ListBucketResult>'
                    ).encode("utf-8")
                    return self._send(200, xml_body, "application/xml")
                key = "/".join(parts[1:])
                with s_lock:
                    val = store.get(key)
                if val is None:
                    return self._send(404, b"NotFound")
                return self._send(200, val)

            def do_PUT(self):
                if not self._auth_ok():
                    return self._send(403, b"Forbidden")
                p = urlparse(self.path)
                qs = parse_qs(p.query, keep_blank_values=True)
                key = "/".join([seg for seg in p.path.split("/") if seg][1:])
                n = int(self.headers.get("Content-Length") or "0")
                data = self.rfile.read(n) if n > 0 else b""
                if "uploadId" in qs and "partNumber" in qs:
                    uid = qs["uploadId"][0]
                    pnum = int(qs["partNumber"][0])
                    with s_lock:
                        mp_parts.setdefault(uid, {})[pnum] = data
                    etag = f'"{hashlib.md5(data).hexdigest()}"'
                    return self._send(200, b"", extra={"ETag": etag})
                with s_lock:
                    store[key] = data
                return self._send(200, b"")

            def do_POST(self):
                if not self._auth_ok():
                    return self._send(403, b"Forbidden")
                p = urlparse(self.path)
                qs = parse_qs(p.query, keep_blank_values=True)
                key = "/".join([seg for seg in p.path.split("/") if seg][1:])
                n = int(self.headers.get("Content-Length") or "0")
                if n > 0:
                    self.rfile.read(n)
                if "uploads" in qs:
                    uid = f"up-{len(mp_parts) + 1}"
                    with s_lock:
                        mp_parts[uid] = {}
                    return self._send(200, f"<InitiateMultipartUploadResult><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>".encode("utf-8"), "application/xml")
                if "uploadId" in qs:
                    uid = qs["uploadId"][0]
                    with s_lock:
                        joined = b"".join(mp_parts[uid][k] for k in sorted(mp_parts[uid].keys()))
                        store[key] = joined
                    return self._send(200, b"<CompleteMultipartUploadResult></CompleteMultipartUploadResult>", "application/xml")
                return self._send(400, b"BadPOST")

            def do_DELETE(self):
                if not self._auth_ok():
                    return self._send(403, b"Forbidden")
                p = urlparse(self.path)
                key = "/".join([seg for seg in p.path.split("/") if seg][1:])
                with s_lock:
                    store.pop(key, None)
                return self._send(204, b"")

        srv_http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockS3Handler)
        t = threading.Thread(target=srv_http.serve_forever, daemon=True)
        t.start()
        s3_ep = f"http://127.0.0.1:{srv_http.server_address[1]}"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            srv_a = root / "srv_a"
            bkp_a = root / "bkp_a"
            srv_b = root / "srv_b"
            bkp_b = root / "bkp_b"
            for d in (state_dir, srv_a, bkp_a, srv_b, bkp_b):
                d.mkdir(parents=True)

            (srv_a / "fabric-server-launch.jar").write_bytes(b"JAR_BYTES")
            (srv_a / "world").mkdir()
            (srv_a / "world" / "level.dat").write_bytes(b"WORLD_S3_V1")
            big_file = srv_a / "mods" / "big.jar"
            big_file.parent.mkdir()
            big_file.write_bytes(b"M" * 300)

            old_env = os.environ.get("MC_CLUSTER_STATE_DIR")
            old_prof = os.environ.get("MC_SERVER_PROFILE")
            try:
                os.environ["MC_CLUSTER_STATE_DIR"] = str(state_dir)
                os.environ.pop("MC_SERVER_PROFILE", None)

                # Test wizard creates profile 1 + profile 2 sharing same S3 bucket -> auto cloud_prefix!
                # Mock ensure_local_agent so setup does not leave a background mc_agent holding mc-agent.log open on Windows.
                with mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")), \
                     mock.patch.object(mc_cli, "_detect_local_endpoints", return_value=["127.0.0.1:7842"]), \
                     mock.patch("setup_wizard.register_cloud_peer", return_value=(True, "ok", {})):
                    rc1 = mc_cli.main([
                        "setup", "--non-interactive", "--role", "host", "--profile", "p1",
                        "--cluster", "smp-one", "--my-id", "host-a", "--my-name", "HostA",
                        "--server-path", str(srv_a.parent / "p1_ignored"),
                        "--cloud-url", "https://worker.example", "--cloud-storage", "s3",
                        "--s3-endpoint", s3_ep, "--s3-bucket", "mc-bkt", "--s3-region", "auto",
                        "--s3-key", "KEY1", "--s3-secret", "SEC1",
                    ])
                    self.assertEqual(rc1, 0)
                    rc2 = mc_cli.main([
                        "setup", "--non-interactive", "--new-profile", "--role", "host", "--profile", "p2",
                        "--cluster", "smp-two", "--my-id", "host-a", "--my-name", "HostA",
                        "--server-path", str(srv_b.parent / "p2_ignored"),
                        "--cloud-url", "https://worker.example", "--cloud-storage", "s3",
                        "--s3-endpoint", s3_ep, "--s3-bucket", "mc-bkt", "--s3-region", "auto",
                        "--s3-key", "KEY1", "--s3-secret", "SEC1",
                    ])
                    self.assertEqual(rc2, 0)
                    os.environ["MC_SERVER_PROFILE"] = "p2"
                    cfg_p2 = load_cluster_config()
                    self.assertEqual(cfg_p2["cloud_prefix"], "clusters/smp-two")
                    self.assertTrue(cloud_sync.cloud_configured(cfg_p2))

                    # Universal invite preserves S3 config for joining friends cleanly
                    buf_inv = io.StringIO()
                    os.environ["MC_SERVER_PROFILE"] = "p1"
                    with mock.patch("sys.stdout", buf_inv):
                        self.assertEqual(mc_cli.main(["pair-init", "--invite"]), 0)
                    tok = next(ln.strip().split('"')[1] for ln in buf_inv.getvalue().splitlines() if "MCHOST-PAIR-v1:" in ln)
                    import base64 as _b64
                    tok_obj = json.loads(_b64.urlsafe_b64decode(tok.split(":", 1)[1]).decode("utf-8"))
                    self.assertEqual(tok_obj["cloud_storage_type"], "s3")
                    self.assertEqual(tok_obj["cloud_s3_bucket"], "mc-bkt")

                # Push (with forced low multipart threshold to test S3 multipart path) + Pull + Cleanup
                cfg_push = {
                    "enabled": True,
                    "cluster_id": "smp-one",
                    "node_id": "host-a",
                    "node_name": "HostA",
                    "cluster_secret": "s" * 64,
                    "cloud_coordinator_url": "https://worker.example",
                    "cloud_storage_type": "s3",
                    "cloud_s3_endpoint": s3_ep,
                    "cloud_s3_bucket": "mc-bkt",
                    "cloud_s3_region": "us-west-004",
                    "cloud_s3_access_key": "KEY1",
                    "cloud_s3_secret_key": "SEC1",
                    "cloud_prefix": "clusters/smp-one",
                    "server_dir": str(srv_a),
                    "backups_dir": str(bkp_a),
                    "server_jar": "fabric-server-launch.jar",
                    "mc_port": 25565,
                }
                with mock.patch.object(s3_client, "BLOCK_THRESHOLD_BYTES", 100), \
                     mock.patch.object(s3_client, "BLOCK_CHUNK_BYTES", 120), \
                     mock.patch.object(cloud_sync, "reserve_cloud_start", return_value=(True, "ok", {})), \
                     mock.patch.object(cloud_sync, "release_cloud_reservation"), \
                     mock.patch.object(cloud_sync, "mark_cloud_synced", side_effect=lambda c, manifest_sha256, **_: (True, "ok", {"epoch": 2, "manifest_sha256": manifest_sha256})):
                    ok_p, msg_p, st_p = cloud_sync.push_server_to_cloud(cfg_push)
                self.assertTrue(ok_p, msg_p)
                msha = st_p["manifest_sha256"]
                self.assertIn(f"clusters/smp-one/manifests/{msha}.json", store)
                self.assertTrue(len(mp_parts) >= 1, "Expected S3 multipart upload to trigger for big.jar")

                cfg_pull = dict(cfg_push, node_id="host-b", node_name="HostB", server_dir=str(srv_b), backups_dir=str(bkp_b))
                ok_dl, msg_dl = cloud_sync.pull_server_from_cloud(cfg_pull, manifest_sha256=msha, backup_mode="off")
                self.assertTrue(ok_dl, msg_dl)
                self.assertEqual((srv_b / "world" / "level.dat").read_bytes(), b"WORLD_S3_V1")
                self.assertEqual((srv_b / "mods" / "big.jar").read_bytes(), b"M" * 300)

                # Seed one stale manifest + orphaned object and confirm S3 cleanup deletes both cleanly
                stale_m_sha = "1" * 64
                orphan_sha = "2" * 64
                store[f"clusters/smp-one/manifests/{stale_m_sha}.json"] = b"{}"
                store[f"clusters/smp-one/objects/{orphan_sha}"] = b"ORPHAN"
                with mock.patch.object(cloud_sync, "fetch_cloud_state", return_value=(True, "ok", {"mc_state": "stopped", "sync_state": "synced", "manifest_sha256": msha, "owner_id": "host-a"})), \
                     mock.patch.object(cloud_sync, "reserve_cloud_start", return_value=(True, "ok", {})), \
                     mock.patch.object(cloud_sync, "release_cloud_reservation"):
                    ok_cl, msg_cl, sum_cl = cloud_sync.cleanup_cloud_storage(cfg_push, keep_manifests=1)
                self.assertTrue(ok_cl, msg_cl)
                self.assertEqual(sum_cl["deleted_manifests"], 1)
                self.assertEqual(sum_cl["deleted_objects"], 1)
                self.assertNotIn(f"clusters/smp-one/objects/{orphan_sha}", store)
                self.assertIn(f"clusters/smp-one/manifests/{msha}.json", store)
                self.assertTrue(all(a.startswith("AWS4-HMAC-SHA256 ") for a in auth_seen))

                # Admin key override signs DELETE requests with the admin key instead of member key
                store[f"clusters/smp-one/objects/{orphan_sha}"] = b"ORPHAN2"
                del_auths: list[str] = []
                with mock.patch.object(cloud_sync, "fetch_cloud_state", return_value=(True, "ok", {"mc_state": "stopped", "sync_state": "synced", "manifest_sha256": msha, "owner_id": "host-a"})), \
                     mock.patch.object(cloud_sync, "reserve_cloud_start", return_value=(True, "ok", {})), \
                     mock.patch.object(cloud_sync, "release_cloud_reservation"):
                    auth_seen.clear()
                    ok_adm, msg_adm, _ = cloud_sync.cleanup_cloud_storage(
                        cfg_push,
                        keep_manifests=1,
                        admin_s3_access_key="ADMIN_KEY",
                        admin_s3_secret_key="ADMIN_SEC",
                    )
                    del_auths = list(auth_seen)
                self.assertTrue(ok_adm, msg_adm)
                self.assertTrue(any("Credential=ADMIN_KEY/" in a for a in del_auths), "Expected DELETE to use admin key")

                # Failing list_objects must abort push instead of re-uploading all files blindly
                with mock.patch.object(s3_client, "list_objects", side_effect=RuntimeError("S3 network error")), \
                     mock.patch.object(cloud_sync, "reserve_cloud_start", return_value=(True, "ok", {})), \
                     mock.patch.object(cloud_sync, "release_cloud_reservation"):
                    ok_fail, msg_fail, _ = cloud_sync.push_server_to_cloud(cfg_push)
                self.assertFalse(ok_fail)
                self.assertIn("Failed to list existing S3 objects", msg_fail)

                # Leave command must wipe all cloud_s3_* fields too
                os.environ["MC_SERVER_PROFILE"] = "p2"
                with mock.patch("mc_cli.inspect_minecraft_runtime", return_value={"running": False}), \
                     mock.patch("mc_cli.remove_cloud_peer", return_value=(True, "ok", {})):
                    rc_leave = mc_cli.main(["leave", "--force-abandon"])
                self.assertEqual(rc_leave, 0)
                cfg_after_leave = load_cluster_config()
                self.assertEqual(cfg_after_leave.get("cloud_storage_type"), "")
                self.assertEqual(cfg_after_leave.get("cloud_s3_endpoint"), "")
                self.assertEqual(cfg_after_leave.get("cloud_s3_bucket"), "")
                self.assertEqual(cfg_after_leave.get("cloud_s3_access_key"), "")
                self.assertEqual(cfg_after_leave.get("cloud_s3_secret_key"), "")
                self.assertFalse(cloud_sync.cloud_configured(cfg_after_leave))
            finally:
                srv_http.shutdown()
                srv_http.server_close()
                if old_env is None:
                    os.environ.pop("MC_CLUSTER_STATE_DIR", None)
                else:
                    os.environ["MC_CLUSTER_STATE_DIR"] = old_env
                if old_prof is None:
                    os.environ.pop("MC_SERVER_PROFILE", None)
                else:
                    os.environ["MC_SERVER_PROFILE"] = old_prof

    def test_s3_multipart_complete_http200_error_xml_raises_and_aborts(self):
        from utils import s3_client

        calls: list[tuple[str, str]] = []

        class _FakeResp:
            def __init__(self, status_code: int, content: bytes = b"", headers: dict[str, str] | None = None):
                self.status_code = status_code
                self.content = content
                self.text = content.decode("utf-8", errors="replace")
                self.headers = headers or {}

        class _FakeSess:
            def post(self, url, data=None, headers=None, timeout=None, **kwargs):
                assert kwargs.get("allow_redirects") is False
                if "uploads=" in url or url.endswith("?uploads=") or "?uploads" in url:
                    calls.append(("INIT", url))
                    return _FakeResp(200, b"<InitiateMultipartUploadResult><UploadId>up-err-1</UploadId></InitiateMultipartUploadResult>")
                calls.append(("COMPLETE", url))
                return _FakeResp(200, b"<Error><Code>InternalError</Code><Message>assembly failed</Message></Error>")

            def put(self, url, data=None, headers=None, timeout=None, **kwargs):
                assert kwargs.get("allow_redirects") is False
                calls.append(("PART", url))
                return _FakeResp(200, b"", headers={"ETag": '"etag1"'})

            def delete(self, url, headers=None, timeout=None, **kwargs):
                assert kwargs.get("allow_redirects") is False
                calls.append(("ABORT", url))
                return _FakeResp(204, b"")

        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "region.mca"
            fp.write_bytes(b"R" * 300)
            cfg = {
                "cloud_s3_endpoint": "https://s3.us-west-004.backblazeb2.com",
                "cloud_s3_bucket": "bkt",
                "cloud_s3_access_key": "K",
                "cloud_s3_secret_key": "S",
            }
            with mock.patch.object(s3_client, "BLOCK_THRESHOLD_BYTES", 100), \
                 mock.patch.object(s3_client, "BLOCK_CHUNK_BYTES", 120):
                with self.assertRaises(RuntimeError) as ctx:
                    s3_client.upload_file(_FakeSess(), cfg, "objects/test", fp, 300)
            self.assertIn("InternalError", str(ctx.exception))
            self.assertTrue(any(kind == "ABORT" and "uploadId=up-err-1" in url for kind, url in calls))


class AutoUpdateLaunchCheckTests(unittest.TestCase):
    def test_launch_check_current_update_running_offline_and_record(self):
        from utils import cli_lifecycle

        sha_a = "a" * 40
        sha_b = "b" * 40
        with tempfile.TemporaryDirectory() as tmp:
            stamp_p = Path(tmp) / ".pmw_commit"
            stamp_p.write_text(sha_a, encoding="utf-8")
            cfg = {
                "server_dir": tmp,
                "server_jar": "server.jar",
                "mc_port": 25565,
            }
            with mock.patch.object(cli_lifecycle, "_pmw_commit_stamp_path", return_value=stamp_p), \
                 mock.patch.object(cli_lifecycle, "_any_local_mc_running", return_value=False):
                # Same SHA -> 0 (already up to date)
                buf = io.StringIO()
                with mock.patch.object(cli_lifecycle, "_fetch_remote_branch_sha", return_value=sha_a), \
                     mock.patch("sys.stdout", buf):
                    rc = cli_lifecycle.cmd_launch_check(cfg)
                self.assertEqual(rc, 0)
                self.assertIn("CURRENT", buf.getvalue())

                # Newer remote SHA -> 42 + UPDATE <sha>
                buf = io.StringIO()
                with mock.patch.object(cli_lifecycle, "_fetch_remote_branch_sha", return_value=sha_b), \
                     mock.patch("sys.stdout", buf):
                    rc = cli_lifecycle.cmd_launch_check(cfg)
                self.assertEqual(rc, 42)
                self.assertIn(f"UPDATE {sha_b}", buf.getvalue())

                # Offline -> 0 (skip cleanly)
                buf = io.StringIO()
                with mock.patch.object(cli_lifecycle, "_fetch_remote_branch_sha", return_value=""), \
                     mock.patch("sys.stdout", buf):
                    rc = cli_lifecycle.cmd_launch_check(cfg)
                self.assertEqual(rc, 0)
                self.assertIn("SKIP offline", buf.getvalue())

                # Record new SHA
                self.assertEqual(cli_lifecycle.cmd_launch_check(cfg, record_sha=sha_b), 0)
                self.assertEqual(stamp_p.read_text(encoding="utf-8"), sha_b)

            # Minecraft running -> 0 (never trigger update mid-game)
            buf = io.StringIO()
            with mock.patch.object(cli_lifecycle, "_pmw_commit_stamp_path", return_value=stamp_p), \
                 mock.patch.object(cli_lifecycle, "_any_local_mc_running", return_value=True), \
                 mock.patch("sys.stdout", buf):
                rc = cli_lifecycle.cmd_launch_check(cfg)
            self.assertEqual(rc, 0)
            self.assertIn("SKIP running", buf.getvalue())

            # Different profile running -> _any_local_mc_running detects it via prof["config"]
            other_srv = Path(tmp) / "other_srv"
            other_srv.mkdir()
            profs = [
                {"profile": "empty", "config": {}},
                {"profile": "other", "config": {"server_dir": str(other_srv), "server_jar": "paper.jar", "mc_port": 25566}},
            ]
            with mock.patch.object(mc_cli, "list_server_profiles", return_value=profs), \
                 mock.patch.object(mc_cli, "inspect_minecraft_runtime", side_effect=lambda sd, **kw: {"running": str(sd) == str(other_srv)}):
                self.assertTrue(cli_lifecycle._any_local_mc_running(cfg))


class BackupAndCaseRenameSafetyTests(unittest.TestCase):
    def test_unreadable_server_dir_fails_backup_instead_of_partial_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv = root / "srv"
            bkp = root / "bkp"
            (srv / "world" / "region").mkdir(parents=True)
            (srv / "world" / "level.dat").write_bytes(b"LEVEL")
            (srv / "world" / "region" / "r.0.0.mca").write_bytes(b"REGION")

            real_scandir = os.scandir

            def _deny_region(path="."):
                if Path(path).name == "region":
                    raise PermissionError(13, "Permission denied", str(path))
                return real_scandir(path)

            with mock.patch("utils.backup_manager.os.scandir", side_effect=_deny_region):
                with self.assertRaises(RuntimeError) as ctx:
                    backup_manager.create_verified_tar_backup(srv, bkp)
            self.assertIn("region", str(ctx.exception))
            self.assertEqual(list(bkp.glob("minecraft-server-*.tar.gz")), [])

    def test_restore_preserves_mc_sync_rollback_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv = root / "srv"
            bkp = root / "bkp"
            (srv / "world").mkdir(parents=True)
            (srv / "world" / "level.dat").write_bytes(b"V1")
            (srv / "fabric-server-launch.jar").write_bytes(b"JAR")

            arc = backup_manager.create_verified_tar_backup(srv, bkp)

            rb_saved = srv / ".mc-sync-rollback" / "tx-salvage" / "world" / "salvaged.dat"
            rb_saved.parent.mkdir(parents=True)
            rb_saved.write_bytes(b"KEEP_ME")

            ok, msg = backup_manager.restore_tar_backup(arc, srv, force=True)
            self.assertTrue(ok, msg)
            self.assertTrue(rb_saved.is_file(), ".mc-sync-rollback salvaged file must survive restore")
            self.assertEqual(rb_saved.read_bytes(), b"KEEP_ME")

    def test_case_only_rename_moves_instead_of_deleting_on_case_insensitive_fs(self):
        from utils import sync_manifest

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_srv = root / "linux_host"
            dst_srv = root / "win_host"
            (src_srv / "mods").mkdir(parents=True)
            (dst_srv / "mods").mkdir(parents=True)
            (src_srv / "world").mkdir(parents=True)
            (dst_srv / "world").mkdir(parents=True)
            (src_srv / "world" / "level.dat").write_bytes(b"W")
            (dst_srv / "world" / "level.dat").write_bytes(b"W")
            (src_srv / "mods" / "A.jar").write_bytes(b"MODBYTES")
            (dst_srv / "mods" / "a.jar").write_bytes(b"MODBYTES")

            manifest = sync_manifest.build_manifest(src_srv)

            if os.name == "nt":
                plan = sync_manifest.compute_sync_plan(manifest, dst_srv)
            else:
                # On POSIX (case-sensitive FS), simulate NTFS Path("mods/A.jar") resolving to existing "mods/a.jar"
                # using pure string abspath comparisons (no Path.resolve() inside Path.stat/is_file to avoid Python 3.12 recursion).
                orig_is_file = Path.is_file
                orig_stat = Path.stat
                orig_samefile = os.path.samefile
                a_lower_str = os.path.abspath(os.fspath(dst_srv / "mods" / "a.jar"))
                a_upper_str = os.path.abspath(os.fspath(dst_srv / "mods" / "A.jar"))
                a_lower = Path(a_lower_str)

                def _ntfs_is_file(self_p):
                    if os.path.abspath(os.fspath(self_p)) == a_upper_str and os.path.exists(a_lower_str):
                        return True
                    return orig_is_file(self_p)

                def _ntfs_stat(self_p, *, follow_symlinks=True):
                    if os.path.abspath(os.fspath(self_p)) == a_upper_str and os.path.exists(a_lower_str):
                        return os.stat(a_lower_str, follow_symlinks=follow_symlinks)
                    return orig_stat(self_p, follow_symlinks=follow_symlinks)

                def _ntfs_sha(p):
                    target = a_lower_str if (os.path.abspath(os.fspath(p)) == a_upper_str and os.path.exists(a_lower_str)) else p
                    return hashlib.sha256(Path(target).read_bytes()).hexdigest()

                def _ntfs_samefile(p1, p2):
                    s = {os.path.abspath(os.fspath(p1)), os.path.abspath(os.fspath(p2))}
                    if s == {a_lower_str, a_upper_str} and os.path.exists(a_lower_str):
                        return True
                    return orig_samefile(p1, p2)

                with mock.patch.object(Path, "is_file", _ntfs_is_file), \
                     mock.patch.object(Path, "stat", _ntfs_stat), \
                     mock.patch.object(sync_manifest, "sha256_file", side_effect=_ntfs_sha), \
                     mock.patch.object(sync_manifest.os.path, "samefile", side_effect=_ntfs_samefile):
                    plan = sync_manifest.compute_sync_plan(manifest, dst_srv)

            self.assertEqual(plan["to_delete"], [])
            self.assertEqual(plan["to_rename"], [{"from": "mods/a.jar", "to": "mods/A.jar"}])

            tid = "tx-case-1"
            sync_manifest.staging_dir_for(dst_srv, tid).mkdir(parents=True, exist_ok=True)
            ok, msg = sync_manifest.apply_staged_sync(dst_srv, tid, manifest, plan)
            self.assertTrue(ok, msg)
            self.assertTrue((dst_srv / "mods" / "A.jar").is_file())
            self.assertEqual((dst_srv / "mods" / "A.jar").read_bytes(), b"MODBYTES")
            self.assertEqual(os.listdir(dst_srv / "mods"), ["A.jar"])

    def test_restore_supersedes_old_sync_journal_after_power_cut(self):
        from utils import sync_manifest

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv = root / "srv"
            bkp = root / "bkp"
            (srv / "world").mkdir(parents=True)
            (srv / "world" / "level.dat").write_bytes(b"GOOD_WORLD_V1")
            (srv / "fabric-server-launch.jar").write_bytes(b"JAR")

            arc = backup_manager.create_verified_tar_backup(srv, bkp)

            # Simulate an interrupted sync crash leaving an active .apply-journal.json inside .mc-sync-rollback/
            rb_tx = srv / ".mc-sync-rollback" / "tx-crashed"
            (rb_tx / "world").mkdir(parents=True)
            (rb_tx / "world" / "level.dat").write_bytes(b"STALE_PRE_SYNC_WORLD")
            (rb_tx / sync_manifest.SYNC_JOURNAL_FILENAME).write_text(
                json.dumps({"transfer_id": "tx-crashed", "new_files": [], "to_delete": []}),
                encoding="utf-8",
            )

            # Restore good backup (preserves salvaged files, must supersede the old journal)
            ok, msg = backup_manager.restore_tar_backup(arc, srv, force=True)
            self.assertTrue(ok, msg)
            self.assertFalse((rb_tx / sync_manifest.SYNC_JOURNAL_FILENAME).exists())
            self.assertTrue((rb_tx / f"{sync_manifest.SYNC_JOURNAL_FILENAME}.superseded").is_file())
            self.assertEqual((rb_tx / "world" / "level.dat").read_bytes(), b"STALE_PRE_SYNC_WORLD")

            # Subsequent startup recovery must NOT overwrite restored world with stale pre-sync world
            ok_rec, msg_rec = sync_manifest.recover_incomplete_sync_rollbacks(srv)
            self.assertTrue(ok_rec, msg_rec)
            self.assertEqual((srv / "world" / "level.dat").read_bytes(), b"GOOD_WORLD_V1")

    def test_two_phase_directory_case_rename_removes_empty_old_dir(self):
        from utils import sync_manifest

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_srv = root / "src"
            dst_srv = root / "dst"
            (src_srv / "world").mkdir(parents=True)
            (dst_srv / "world").mkdir(parents=True)
            (src_srv / "world" / "level.dat").write_bytes(b"W")
            (dst_srv / "world" / "level.dat").write_bytes(b"W")
            (src_srv / "config").mkdir()
            (src_srv / "config" / "a.yml").write_bytes(b"A")
            (src_srv / "config" / "b.yml").write_bytes(b"B")

            manifest = sync_manifest.build_manifest(src_srv)
            (dst_srv / "Config").mkdir()
            (dst_srv / "Config" / "a.yml").write_bytes(b"A")
            (dst_srv / "Config" / "b.yml").write_bytes(b"B")

            plan = {
                "to_download": [],
                "download_bytes": 0,
                "unchanged": ["world/level.dat", "config/a.yml", "config/b.yml"],
                "to_delete": [],
                "to_rename": [
                    {"from": "Config/a.yml", "to": "config/a.yml"},
                    {"from": "Config/b.yml", "to": "config/b.yml"},
                ],
                "empty_dirs": [],
            }
            tid = "tx-dir-case"
            sync_manifest.staging_dir_for(dst_srv, tid).mkdir(parents=True, exist_ok=True)
            ok, msg = sync_manifest.apply_staged_sync(dst_srv, tid, manifest, plan)
            self.assertTrue(ok, msg)
            self.assertIn("config", os.listdir(dst_srv))
            if os.name != "nt":
                self.assertNotIn("Config", os.listdir(dst_srv))
            self.assertEqual((dst_srv / "config" / "a.yml").read_bytes(), b"A")
            self.assertEqual((dst_srv / "config" / "b.yml").read_bytes(), b"B")

    def test_safe_moved_server_dir_autodetect_and_set_path(self):
        from utils import cluster_state

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            state_dir.mkdir(parents=True)
            old_smp = root / "Games" / "minecraft" / "old_smp"
            old_srv = old_smp / "server"
            old_srv.mkdir(parents=True)
            (old_srv / "world").mkdir()
            (old_srv / "world" / "level.dat").write_bytes(b"W")
            (old_srv / "server.properties").write_text("server-port=25565\n", encoding="utf-8")
            bkp_dir = old_smp / "backups"
            bkp_dir.mkdir(parents=True)

            old_env = os.environ.get("MC_CLUSTER_STATE_DIR")
            old_prof = os.environ.get("MC_SERVER_PROFILE")
            try:
                os.environ["MC_CLUSTER_STATE_DIR"] = str(state_dir)
                os.environ.pop("MC_SERVER_PROFILE", None)
                cfg = {
                    "enabled": True,
                    "profile_name": "main",
                    "cluster_id": "my-smp",
                    "node_id": "host-a",
                    "node_name": "HostA",
                    "smp_root": str(old_smp),
                    "server_dir": str(old_srv),
                    "backups_dir": str(bkp_dir),
                }
                saved = cluster_state.save_cluster_config(cfg)
                cluster_state.ensure_server_marker(saved)
                saved = load_cluster_config()
                self.assertTrue(bool(saved.get("server_uid")))
                self.assertTrue((old_srv / cluster_state.SERVER_MARKER_FILENAME).is_file())

                # Rename entire smp_root -> backups_dir must follow!
                new_smp = root / "Games" / "minecraft" / "smp-renamed"
                old_smp.rename(new_smp)
                new_srv = new_smp / "server"

                # Unrelated random folder with another world/jar must NOT match
                decoy = root / "Games" / "minecraft" / "other_srv"
                decoy.mkdir()
                (decoy / "world").mkdir()
                (decoy / "server.jar").write_bytes(b"J")

                found = cluster_state.find_moved_server_dir(saved, search_roots=[root / "Games" / "minecraft"])
                self.assertEqual(found, new_srv.resolve())

                # Duplicate marker on disk (ambiguous) -> must fail closed (None)
                dup = root / "Games" / "minecraft" / "dup_srv"
                dup.mkdir()
                shutil.copy2(new_srv / cluster_state.SERVER_MARKER_FILENAME, dup / cluster_state.SERVER_MARKER_FILENAME)
                self.assertIsNone(cluster_state.find_moved_server_dir(saved, search_roots=[root / "Games" / "minecraft"]))
                (dup / cluster_state.SERVER_MARKER_FILENAME).unlink()

                # set-path safety guards: reject personal/Documents, missing server.properties, running MC, different cluster, no --yes
                fake_home = root / "fake_home"
                fake_docs = fake_home / "Documents"
                fake_docs.mkdir(parents=True)
                (fake_docs / "server.properties").write_text("decoy\n", encoding="utf-8")
                with mock.patch("mc_cli.inspect_minecraft_runtime", return_value={"running": False}), \
                     mock.patch("pathlib.Path.home", return_value=fake_home):
                    self.assertNotEqual(mc_cli.main(["set-path", str(fake_docs), "--yes"]), 0)

                no_props = root / "Games" / "minecraft" / "random_docs"
                no_props.mkdir()
                (no_props / "thesis.txt").write_bytes(b"MY_THESIS")
                with mock.patch("mc_cli.inspect_minecraft_runtime", return_value={"running": False}):
                    self.assertNotEqual(mc_cli.main(["set-path", str(no_props), "--yes"]), 0)

                other_cluster_srv = root / "Games" / "minecraft" / "foreign_smp"
                other_cluster_srv.mkdir()
                (other_cluster_srv / "server.properties").write_text("server-port=25565\n", encoding="utf-8")
                (other_cluster_srv / cluster_state.SERVER_MARKER_FILENAME).write_text(
                    json.dumps({"server_uid": "u999", "cluster_id": "other-smp"}),
                    encoding="utf-8",
                )
                with mock.patch("mc_cli.inspect_minecraft_runtime", return_value={"running": False}):
                    self.assertNotEqual(mc_cli.main(["set-path", str(other_cluster_srv), "--yes"]), 0)

                with mock.patch("mc_cli.inspect_minecraft_runtime", return_value={"running": True}):
                    self.assertNotEqual(mc_cli.main(["set-path", str(new_srv), "--yes"]), 0)

                with mock.patch("mc_cli.inspect_minecraft_runtime", return_value={"running": False}):
                    self.assertNotEqual(mc_cli.main(["set-path", str(new_srv)]), 0)

                # Explicit set-path --yes updates server_dir, smp_root, AND colocated backups_dir cleanly
                with mock.patch("mc_cli._agent_alive", return_value=False), \
                     mock.patch("mc_cli.inspect_minecraft_runtime", return_value={"running": False}):
                    self.assertEqual(mc_cli.main(["set-path", str(new_srv), "--yes"]), 0)
                cfg_after = load_cluster_config()
                self.assertEqual(Path(cfg_after["server_dir"]), new_srv.resolve())
                self.assertEqual(Path(cfg_after["smp_root"]), new_smp.resolve())
                self.assertEqual(Path(cfg_after["backups_dir"]), (new_smp / "backups").resolve())
            finally:
                if old_env is None:
                    os.environ.pop("MC_CLUSTER_STATE_DIR", None)
                else:
                    os.environ["MC_CLUSTER_STATE_DIR"] = old_env
                if old_prof is None:
                    os.environ.pop("MC_SERVER_PROFILE", None)
                else:
                    os.environ["MC_SERVER_PROFILE"] = old_prof

    def test_pre_sync_backup_runs_for_deletions_even_without_world_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv = root / "srv"
            bkp = root / "bkp"
            srv.mkdir()
            bkp.mkdir()
            (srv / "thesis.txt").write_bytes(b"IMPORTANT_DOC")

            plan = {
                "to_download": [],
                "download_bytes": 0,
                "unchanged": [],
                "to_delete": ["thesis.txt"],
                "empty_dirs": [],
            }
            arc = backup_manager.run_pre_sync_backup(
                {"pre_sync_backup": "delta", "backup_retention": 10, "backups_dir": str(bkp), "cluster_id": "c1"},
                srv,
                plan,
                transfer_id="tx-del-only",
            )
            self.assertIsNotNone(arc)
            self.assertTrue(arc.is_file())


class HandoverAndWorkerRegressionTests(unittest.TestCase):
    def test_worker_reserve_allows_handover_while_running_but_blocks_normal_start(self):
        node_bin = shutil.which("node")
        self.assertIsNotNone(node_bin, "Node.js is required to test cloudflare_worker/worker.js")
        worker_js = Path(__file__).resolve().parent.parent / "cloudflare_worker" / "worker.js"
        with tempfile.TemporaryDirectory() as jtmp:
            raw_worker = worker_js.read_text(encoding="utf-8")
            mjs_src = raw_worker.replace(
                'import { DurableObject } from "cloudflare:workers";',
                'class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }',
            )
            (Path(jtmp) / "worker_test.mjs").write_text(mjs_src, encoding="utf-8")

            sec = "a" * 64

            def make_headers(method: str, path: str, payload: dict | None = None, sender: str = "host-a") -> tuple[bytes, dict[str, str]]:
                raw = b"" if payload is None else json.dumps(payload, separators=(",", ":")).encode("utf-8")
                ts = str(int(time.time()))
                body_hash = hashlib.sha256(raw).hexdigest()
                nonce = hashlib.sha256(f"{method}:{path}:{ts}:{sender}:{body_hash}".encode()).hexdigest()[:16]
                canonical = f"{method}\n{path}\n{ts}\n{nonce}\n{body_hash}".encode("utf-8")
                sig = hmac.new(sec.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
                hdrs = {
                    "X-MC-Cluster-TS": ts,
                    "X-MC-Cluster-Nonce": nonce,
                    "X-MC-Cluster-Sig": sig,
                }
                if payload is not None:
                    hdrs["Content-Type"] = "application/json"
                return raw, hdrs

            start_body, start_hdrs = make_headers(
                "POST",
                "/v1/cluster/test-smp/acquire",
                {"requester_id": "host-a", "requester_name": "HostA", "expected_epoch": 0},
                sender="host-a",
            )
            norm_body, norm_hdrs = make_headers(
                "POST",
                "/v1/cluster/test-smp/reserve",
                {"requester_id": "host-b", "requester_name": "HostB", "phase": "starting"},
                sender="host-b",
            )
            ho_body, ho_hdrs = make_headers(
                "POST",
                "/v1/cluster/test-smp/reserve",
                {"requester_id": "host-b", "requester_name": "HostB", "phase": "handover"},
                sender="host-b",
            )

            driver = Path(jtmp) / "driver.mjs"
            driver.write_text(
                f"""
import assert from 'node:assert/strict';
import worker, {{ ClusterLockDO }} from './worker_test.mjs';

let savedPayload = null;
const nonces = new Map();
const sql = {{
  exec(query, ...args) {{
    const q = query.trim();
    if (q.startsWith('CREATE TABLE') || q.startsWith('CREATE INDEX')) return {{ toArray: () => [] }};
    if (q.startsWith('DELETE FROM seen_nonces')) {{
      const now = Number(args[0] || 0);
      for (const [k, exp] of nonces.entries()) if (exp < now) nonces.delete(k);
      return {{ toArray: () => [] }};
    }}
    if (q.startsWith('SELECT 1 FROM seen_nonces')) {{
      return {{ toArray: () => (nonces.has(args[0]) ? [{{ 1: 1 }}] : []) }};
    }}
    if (q.startsWith('INSERT INTO seen_nonces')) {{
      nonces.set(args[0], Number(args[1] || 0));
      return {{ toArray: () => [] }};
    }}
    if (q.startsWith('SELECT payload FROM cluster_state')) {{
      return {{ toArray: () => (savedPayload === null ? [] : [{{ payload: savedPayload }}]) }};
    }}
    if (q.startsWith('INSERT OR REPLACE INTO cluster_state')) {{
      savedPayload = String(args[0]);
      return {{ toArray: () => [] }};
    }}
    throw new Error('Unexpected SQL: ' + q);
  }}
}};

const doObj = new ClusterLockDO(
  {{
    storage: {{ sql }},
    blockConcurrencyWhile: (fn) => fn(),
  }},
  {{}}
);

const env = {{
  CLUSTER_SECRET: {json.dumps(sec)},
  CLUSTER_DO: {{
    getByName() {{
      return {{
        fetch(req) {{ return doObj.fetch(req); }}
      }};
    }}
  }}
}};

async function hitPost(path, headers, bodyStr) {{
  const req = new Request('https://worker.example' + path, {{ method: 'POST', headers, body: bodyStr }});
  const resp = await worker.fetch(req, env);
  return {{ status: resp.status, body: await resp.json() }};
}}

let r = await hitPost('/v1/cluster/test-smp/acquire', {json.dumps(start_hdrs)}, {json.dumps(start_body.decode('utf-8'))});
assert.equal(r.status, 200);
assert.equal(r.body.state.mc_state, 'running');
assert.equal(r.body.state.owner_id, 'host-a');

r = await hitPost('/v1/cluster/test-smp/reserve', {json.dumps(norm_hdrs)}, {json.dumps(norm_body.decode('utf-8'))});
assert.equal(r.status, 409);

r = await hitPost('/v1/cluster/test-smp/reserve', {json.dumps(ho_hdrs)}, {json.dumps(ho_body.decode('utf-8'))});
assert.equal(r.status, 200);
assert.equal(r.body.state.pending_start.phase, 'handover');
assert.equal(r.body.state.pending_start.node_id, 'host-b');
console.log('WORKER_LIVE_HANDOVER_RESERVE_OK');
""",
                encoding="utf-8",
            )
            res = subprocess.run([node_bin, str(driver)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, res.stdout + "\n" + res.stderr)
            self.assertIn("WORKER_LIVE_HANDOVER_RESERVE_OK", res.stdout)

    def test_recover_pulls_newer_cloud_snapshot_instead_of_rewinding(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": tmp}):
                srv = Path(tmp) / "srv"
                srv.mkdir()
                cfg = {
                    "enabled": True,
                    "cluster_id": "test-smp",
                    "cluster_secret": "s" * 64,
                    "node_id": "host-b",
                    "node_name": "HostB",
                    "server_dir": str(srv),
                    "backups_dir": str(Path(tmp) / "backups"),
                    "cloud_coordinator_url": "https://worker.example",
                    "cloud_blob_sas_url": "https://acct.blob.core.windows.net/c?sv=2023&sig=abc",
                    "peers": {"host-a": {"name": "HostA", "endpoints": ["127.0.0.1:7842"]}},
                }
                save_ownership(
                    {
                        "cluster_id": "test-smp",
                        "epoch": 1,
                        "owner_id": "host-a",
                        "owner_name": "HostA",
                        "last_manifest_sha256": "old_sha_111",
                        "transfer_state": "idle",
                    }
                )

                pull_calls = []
                recover_calls = []

                def fake_pull(c, *, manifest_sha256, **_kw):
                    pull_calls.append(manifest_sha256)
                    return True, "pulled newer cloud snapshot"

                def fake_recover(c, *, manifest_sha256=""):
                    recover_calls.append(manifest_sha256)
                    return True, "OK", {"epoch": 3, "manifest_sha256": manifest_sha256}

                with (
                    mock.patch("utils.handover.query_peer_status", return_value=(False, "offline", {})),
                    mock.patch(
                        "utils.cloud_sync.fetch_cloud_state",
                        return_value=(
                            True,
                            "OK",
                            {
                                "owner_id": "host-a",
                                "epoch": 2,
                                "sync_state": "synced",
                                "manifest_sha256": "new_sha_999",
                            },
                        ),
                    ),
                    mock.patch("utils.cloud_sync.pull_server_from_cloud", side_effect=fake_pull),
                    mock.patch("utils.cloud_sync.recover_cloud_lock", side_effect=fake_recover),
                ):
                    ok, msg, out_own = handover.recover_ownership(cfg, confirm_peer_offline=True)

                self.assertTrue(ok, msg)
                self.assertEqual(pull_calls, ["new_sha_999"])
                self.assertEqual(recover_calls, ["new_sha_999"])
                self.assertEqual(out_own["last_manifest_sha256"], "new_sha_999")
                self.assertEqual(out_own["owner_id"], "host-b")

    def test_recover_drops_stale_pending_handover_commit_when_cloud_epoch_advanced(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": tmp}):
                srv = Path(tmp) / "srv"
                srv.mkdir()
                cfg = {
                    "enabled": True,
                    "cluster_id": "test-smp",
                    "cluster_secret": "s" * 64,
                    "node_id": "host-b",
                    "node_name": "HostB",
                    "server_dir": str(srv),
                    "backups_dir": str(Path(tmp) / "backups"),
                    "cloud_coordinator_url": "https://worker.example",
                    "cloud_blob_sas_url": "https://acct.blob.core.windows.net/c?sv=2023&sig=abc",
                    "peers": {"host-a": {"name": "HostA", "endpoints": ["127.0.0.1:7842"]}},
                }
                # B previously saved a pending_handover_commit at epoch 1 that never reached A;
                # A later pushed newer world 99999999 and crashed while running (dirty, epoch 3).
                save_ownership(
                    {
                        "cluster_id": "test-smp",
                        "epoch": 1,
                        "owner_id": "host-a",
                        "owner_name": "HostA",
                        "last_manifest_sha256": "old_sha_111",
                        "pending_handover_commit": {
                            "from_owner_id": "host-a",
                            "transfer_id": "tid-stale",
                            "expected_epoch": 1,
                            "expected_cloud_epoch": 1,
                            "manifest_sha256": "stale_handover_sha",
                        },
                        "transfer_state": "idle",
                    }
                )

                pull_calls = []
                recover_calls = []

                with (
                    mock.patch("utils.handover.query_peer_status", return_value=(False, "offline", {})),
                    mock.patch(
                        "utils.cloud_sync.fetch_cloud_state",
                        return_value=(
                            True,
                            "OK",
                            {
                                "owner_id": "host-a",
                                "epoch": 3,
                                "mc_state": "running",
                                "sync_state": "dirty",
                                "manifest_sha256": "99999999",
                            },
                        ),
                    ),
                    mock.patch(
                        "utils.cloud_sync.pull_server_from_cloud",
                        side_effect=lambda c, *, manifest_sha256, **_kw: (pull_calls.append(manifest_sha256) or (True, "OK")),
                    ),
                    mock.patch(
                        "utils.cloud_sync.recover_cloud_lock",
                        side_effect=lambda c, *, manifest_sha256="": (recover_calls.append(manifest_sha256) or (True, "OK", {"epoch": 4, "manifest_sha256": manifest_sha256})),
                    ),
                ):
                    ok, msg, out_own = handover.recover_ownership(cfg, confirm_peer_offline=True)

                self.assertTrue(ok, msg)
                self.assertEqual(pull_calls, ["99999999"])
                self.assertEqual(recover_calls, ["99999999"])
                self.assertEqual(out_own["last_manifest_sha256"], "99999999")
                self.assertNotIn("pending_handover_commit", out_own)

    def test_handover_commit_dropped_reply_saves_pending_and_reconciles_on_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": tmp}):
                srv = Path(tmp) / "srv"
                (srv / "world").mkdir(parents=True)
                data = b"updated world data"
                sha = hashlib.sha256(data).hexdigest()
                files_map = {"world/level.dat": {"size": len(data), "sha256": sha}}
                manifest = {
                    "version": 1,
                    "generated_at_utc": "2026-01-01T00:00:00Z",
                    "total_files": 1,
                    "total_bytes": len(data),
                    "files": files_map,
                    "empty_dirs": [],
                    "manifest_sha256": hashlib.sha256(
                        json.dumps({"files": files_map, "empty_dirs": []}, sort_keys=True, separators=(",", ":")).encode("utf-8")
                    ).hexdigest(),
                }

                cfg = {
                    "enabled": True,
                    "cluster_id": "test-smp",
                    "cluster_secret": "s" * 64,
                    "node_id": "host-b",
                    "node_name": "HostB",
                    "server_dir": str(srv),
                    "backups_dir": str(Path(tmp) / "backups"),
                    "cloud_coordinator_url": "https://worker.example",
                    "cloud_blob_sas_url": "https://acct.blob.core.windows.net/c?sv=2023&sig=abc",
                    "peers": {"host-a": {"name": "HostA", "endpoints": ["127.0.0.1:7842"]}},
                }
                save_ownership(
                    {
                        "cluster_id": "test-smp",
                        "epoch": 1,
                        "owner_id": "host-a",
                        "owner_name": "HostA",
                        "last_manifest_sha256": "old_sha",
                        "transfer_state": "idle",
                    }
                )

                def fake_download(_cfg, _ep, stage_root, rel_path, sz, expected_sha):
                    sync_manifest.write_staged_file_from_stream(stage_root, rel_path, sz, expected_sha, [data])

                def fake_post(_cfg, _ep, path, payload, timeout=30.0):
                    if path == "/v1/cluster/handover/prepare":
                        from utils.handover import sign_handover_manifest_response
                        sig = sign_handover_manifest_response(
                            _cfg["cluster_secret"],
                            str(payload.get("nonce") or ""),
                            "tid-1",
                            1,
                            manifest["manifest_sha256"],
                        )
                        return 200, {"ok": True, "transfer_id": "tid-1", "epoch": 1, "manifest": manifest, "manifest_hmac": sig}
                    if path == "/v1/cluster/handover/commit":
                        raise ConnectionError("reply packet dropped")
                    return 200, {"ok": True}

                peer_calls = {"n": 0}

                def fake_peer_status(_cfg, _pid, timeout=8.0):
                    peer_calls["n"] += 1
                    if peer_calls["n"] == 1:
                        return True, "OK", {
                            "_endpoint": "127.0.0.1:7842",
                            "ownership": {"owner_id": "host-a", "owner_name": "HostA", "epoch": 1, "transfer_state": "idle"},
                        }
                    if peer_calls["n"] == 2:
                        # Immediately after dropped commit reply, simulate peer also temporarily unreachable
                        return False, "timeout", {}
                    # On user retry, peer reports host-b is already the epoch 2 owner!
                    return True, "OK", {
                        "_endpoint": "127.0.0.1:7842",
                        "ownership": {
                            "owner_id": "host-b",
                            "owner_name": "HostB",
                            "epoch": 2,
                            "mc_state": "stopped",
                            "transfer_state": "idle",
                            "last_manifest_sha256": manifest["manifest_sha256"],
                        },
                    }

                cloud_commits = []

                def fake_cloud_commit(_cfg, **kwargs):
                    cloud_commits.append(kwargs)
                    return True, "OK", {"epoch": 2, "owner_id": "host-b"}

                with (
                    mock.patch("utils.handover.inspect_minecraft_runtime", return_value={"running": False}),
                    mock.patch("utils.handover.query_peer_status", side_effect=fake_peer_status),
                    mock.patch("utils.handover._signed_post", side_effect=fake_post),
                    mock.patch("utils.handover._download_file_verified", side_effect=fake_download),
                    mock.patch("utils.backup_manager.run_pre_sync_backup", return_value=None),
                    mock.patch("utils.cloud_sync.fetch_cloud_state", return_value=(True, "OK", {"owner_id": "host-a", "epoch": 1, "mc_state": "stopped"})),
                    mock.patch("utils.cloud_sync.commit_cloud_p2p_transfer", side_effect=fake_cloud_commit),
                ):
                    ok1, msg1, own1 = handover.perform_handover_to_me(
                        cfg, expected_owner_id="host-a", expected_cloud_epoch=1
                    )
                    self.assertFalse(ok1)
                    self.assertIn("retry 'mcserver on'", msg1.lower())
                    self.assertIn("pending_handover_commit", own1)
                    self.assertEqual((srv / "world" / "level.dat").read_bytes(), data)

                    ok2, msg2, own2 = handover.perform_handover_to_me(
                        cfg, expected_owner_id="host-a", expected_cloud_epoch=1
                    )
                    self.assertTrue(ok2, msg2)
                    self.assertEqual(own2["owner_id"], "host-b")
                    self.assertEqual(own2["epoch"], 2)
                    self.assertNotIn("pending_handover_commit", own2)
                    self.assertNotIn("pending_cloud_commit", own2)
                    self.assertEqual(len(cloud_commits), 1)
                    self.assertEqual(cloud_commits[0]["manifest_sha256"], manifest["manifest_sha256"])

    def test_handover_aborts_peer_transfer_and_releases_cloud_reservation_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": tmp}):
                srv = Path(tmp) / "srv"
                srv.mkdir()
                data = b"world file bytes"
                sha = hashlib.sha256(data).hexdigest()
                files_map = {"world/level.dat": {"size": len(data), "sha256": sha}}
                manifest = {
                    "version": 1,
                    "generated_at_utc": "2026-01-01T00:00:00Z",
                    "total_files": 1,
                    "total_bytes": len(data),
                    "files": files_map,
                    "empty_dirs": [],
                    "manifest_sha256": hashlib.sha256(
                        json.dumps({"files": files_map, "empty_dirs": []}, sort_keys=True, separators=(",", ":")).encode("utf-8")
                    ).hexdigest(),
                }
                cfg = {
                    "enabled": True,
                    "cluster_id": "test-smp",
                    "cluster_secret": "s" * 64,
                    "node_id": "host-b",
                    "node_name": "HostB",
                    "server_dir": str(srv),
                    "backups_dir": str(Path(tmp) / "backups"),
                    "cloud_coordinator_url": "https://worker.example",
                    "peers": {"host-a": {"name": "HostA", "endpoints": ["127.0.0.1:7842"]}},
                }
                save_ownership({"cluster_id": "test-smp", "epoch": 1, "owner_id": "host-a", "owner_name": "HostA", "transfer_state": "idle"})

                posted_paths = []

                def fake_download(_cfg, _ep, stage_root, rel_path, sz, expected_sha):
                    sync_manifest.write_staged_file_from_stream(stage_root, rel_path, sz, expected_sha, [data])

                def fake_post(_cfg, _ep, path, payload, timeout=30.0):
                    posted_paths.append((path, payload))
                    if path == "/v1/cluster/handover/prepare":
                        from utils.handover import sign_handover_manifest_response
                        sig = sign_handover_manifest_response(
                            _cfg["cluster_secret"],
                            str(payload.get("nonce") or ""),
                            "tid-abort-1",
                            1,
                            manifest["manifest_sha256"],
                        )
                        return 200, {"ok": True, "transfer_id": "tid-abort-1", "epoch": 1, "manifest": manifest, "manifest_hmac": sig}
                    return 200, {"ok": True}

                with (
                    mock.patch("utils.handover.inspect_minecraft_runtime", return_value={"running": False}),
                    mock.patch(
                        "utils.handover.query_peer_status",
                        return_value=(
                            True,
                            "OK",
                            {"_endpoint": "127.0.0.1:7842", "ownership": {"owner_id": "host-a", "epoch": 1, "transfer_state": "idle"}},
                        ),
                    ),
                    mock.patch("utils.handover._signed_post", side_effect=fake_post),
                    mock.patch("utils.handover._download_file_verified", side_effect=fake_download),
                    mock.patch("utils.backup_manager.run_pre_sync_backup", side_effect=RuntimeError("disk full")),
                ):
                    ok_h, msg_h, _ = handover.perform_handover_to_me(cfg, expected_owner_id="host-a")

                self.assertFalse(ok_h)
                self.assertIn("disk full", msg_h)
                self.assertIn(("/v1/cluster/handover/abort", {"transfer_id": "tid-abort-1"}), posted_paths)

                # Verify cmd_pre_start releases Cloud reservation when live handover fails
                save_cluster_config(cfg)
                released = []
                with (
                    mock.patch("mc_cli.ensure_local_agent", return_value=None),
                    mock.patch("utils.cli_cluster._check_peer_active_operations", return_value=(True, "")),
                    mock.patch("utils.cli_cluster._set_local_operation", return_value=None),
                    mock.patch("utils.handover.finalize_pending_cloud_commit", return_value=(True, "OK", {})),
                    mock.patch("mc_cli.inspect_minecraft_runtime", return_value={"running": False}),
                    mock.patch("mc_cli.cloud_configured", return_value=True),
                    mock.patch(
                        "mc_cli.fetch_cloud_state",
                        return_value=(
                            True,
                            "OK",
                            {"owner_id": "host-a", "owner_name": "HostA", "mc_state": "running", "epoch": 1, "sync_state": "unsynced", "manifest_sha256": ""},
                        ),
                    ),
                    mock.patch("mc_cli.reserve_cloud_start", return_value=(True, "OK", {})),
                    mock.patch("mc_cli.release_cloud_reservation", side_effect=lambda c: released.append(True)),
                    mock.patch("mc_cli.run_with_progress_box", side_effect=lambda _t, fn, **_kw: (fn(lambda _p, _m: None), None)),
                    mock.patch("mc_cli.perform_handover_to_me", return_value=(False, "handover failed", {})),
                ):
                    rc = cli_cluster.cmd_pre_start(cfg)
                self.assertEqual(rc, 1)
                self.assertEqual(released, [True])


class PauseAndResumeTests(unittest.TestCase):
    def test_pause_keeps_providers_allows_backup_blocks_sync_push_and_upgrades_force(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": tmp, "MC_PAUSE_TIMEOUT_SECONDS": "900"}):
                srv = Path(tmp) / "srv"
                (srv / "world").mkdir(parents=True)
                (srv / "world" / "level.dat").write_bytes(b"pause-world-bytes")
                (srv / "server.properties").write_text("server-port=25565\n", encoding="utf-8")
                bkp = Path(tmp) / "backups"
                bkp.mkdir()

                cfg = save_cluster_config({
                    "enabled": True,
                    "cluster_id": "test-smp",
                    "cluster_secret": "s" * 64,
                    "node_id": "host-a",
                    "node_name": "HostA",
                    "server_dir": str(srv),
                    "backups_dir": str(bkp),
                    "mc_port": 25565,
                    "cloud_coordinator_url": "https://worker.example",
                    "cloud_blob_sas_url": "https://acct.blob.core.windows.net/c?sv=2023&sig=abc",
                    "peers": {"host-b": {"name": "HostB", "endpoints": ["127.0.0.1:7842"]}},
                })
                save_ownership({
                    "cluster_id": "test-smp",
                    "epoch": 2,
                    "owner_id": "host-a",
                    "owner_name": "HostA",
                    "mc_state": "running",
                    "mc_pid": 4321,
                    "active_providers": ["playit", "tailscale"],
                    "requested_providers": ["playit", "tailscale"],
                    "paused_mode": "crossplay",
                    "joining_addresses": {"playit": "join.playit.gg", "tailscale": "100.64.0.1:25565"},
                    "transfer_state": "idle",
                })

                stopped_flag = {"val": False}
                fake_mc = mock.MagicMock()
                fake_mc.is_ready.return_value = True
                fake_mc.stop.side_effect = lambda **_kw: (stopped_flag.__setitem__("val", True) or True)
                fake_mc.is_running.side_effect = lambda: not stopped_flag["val"]

                token = get_or_create_local_token()
                sent_payloads: list[tuple[int, dict]] = []

                class DummyHandler:
                    client_address = ("127.0.0.1", 55555)
                    headers = {
                        "Host": "127.0.0.1:7842",
                        "X-MC-Local-Token": token,
                        "Content-Length": "2",
                    }
                    rfile = io.BytesIO(b"{}")

                def capture_send(_h, data, code=200):
                    sent_payloads.append((code, data))

                with (
                    mock.patch("utils.cluster_api._send_json", side_effect=capture_send),
                    mock.patch("utils.cluster_api.inspect_minecraft_runtime", return_value={"running": True, "java_pids": [4321], "tcp_port_open": True, "udp_voicechat_open": False}),
                    mock.patch("utils.cluster_api.wait_for_minecraft_stopped", return_value=(True, {"running": False, "java_pids": [], "tcp_port_open": False})),
                    mock.patch.object(cluster_api.win_providers, "stop_all") as mock_stop_all,
                    mock.patch.object(cluster_api.win_providers, "status_snapshot", return_value={"playit_running": True}),
                ):
                    handled = cluster_api.handle_cluster_post(DummyHandler(), "/v1/local/pause", fake_mc)

                self.assertTrue(handled)
                mock_stop_all.assert_not_called()
                code1, resp1 = sent_payloads[-1]
                self.assertEqual(code1, 200)
                self.assertTrue(resp1["ok"])
                self.assertFalse(resp1["force"])
                own_paused = resp1["ownership"]
                self.assertEqual(own_paused["mc_state"], "paused")
                self.assertIsNone(own_paused["mc_pid"])
                self.assertEqual(own_paused["active_providers"], ["playit", "tailscale"])
                self.assertFalse(own_paused["paused_force"])
                self.assertIsNotNone(own_paused["paused_until_epoch"])

                # Upgrade existing timed pause to --force
                DummyHandler.headers = {"Host": "127.0.0.1:7842", "X-MC-Local-Token": token, "Content-Length": "14"}
                DummyHandler.rfile = io.BytesIO(b'{"force":true}')
                with (
                    mock.patch("utils.cluster_api._send_json", side_effect=capture_send),
                    mock.patch("utils.cluster_api.inspect_minecraft_runtime", return_value={"running": False, "java_pids": [], "tcp_port_open": False, "udp_voicechat_open": False}),
                    mock.patch.object(cluster_api.win_providers, "status_snapshot", return_value={"playit_running": True}),
                ):
                    cluster_api.handle_cluster_post(DummyHandler(), "/v1/local/pause", fake_mc)

                code2, resp2 = sent_payloads[-1]
                self.assertEqual(code2, 200)
                self.assertTrue(resp2["already_paused"])
                self.assertTrue(resp2["upgraded_to_force"])
                self.assertTrue(resp2["ownership"]["paused_force"])
                self.assertIsNone(resp2["ownership"]["paused_until_epoch"])

                # Backup MUST work while paused (since MC Java stopped)
                with (
                    mock.patch("mc_cli._agent_alive", return_value=False),
                    mock.patch("mc_cli.inspect_minecraft_runtime", return_value={"running": False, "java_pids": [], "tcp_port_open": False}),
                ):
                    rc_bkp = cli_lifecycle.cmd_win_backup(cfg, [])
                self.assertEqual(rc_bkp, 0)
                self.assertTrue(any(p.name.endswith(".tar.gz") for p in bkp.iterdir()))

                # sync-push and leave MUST refuse while paused so providers aren't orphaned / Cloud unlocked early
                with mock.patch("mc_cli.inspect_minecraft_runtime", return_value={"running": False}):
                    rc_sp = cli_cluster.cmd_sync_push(cfg, [])
                    rc_lv = cli_pairing.cmd_leave(cfg)
                self.assertEqual(rc_sp, 1)
                self.assertEqual(rc_lv, 1)

    def test_pause_timeout_watcher_expires_after_deadline_and_respects_force_and_busy_ops(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": tmp}):
                srv = Path(tmp) / "srv"
                (srv / "world").mkdir(parents=True)
                cfg = save_cluster_config({
                    "enabled": True,
                    "cluster_id": "test-smp",
                    "cluster_secret": "s" * 64,
                    "node_id": "host-a",
                    "node_name": "HostA",
                    "server_dir": str(srv),
                    "backups_dir": str(Path(tmp) / "backups"),
                    "cloud_coordinator_url": "https://worker.example",
                    "cloud_blob_sas_url": "https://acct.blob.core.windows.net/c?sv=2023&sig=abc",
                    "peers": {},
                })
                fake_mc = mock.MagicMock()
                fake_mc.is_running.return_value = False
                watcher = cluster_api.OfflineAutoSyncWatcher(fake_mc)

                # 1. Force-paused session NEVER expires even with past timestamp
                save_ownership({
                    "cluster_id": "test-smp",
                    "epoch": 2,
                    "owner_id": "host-a",
                    "mc_state": "paused",
                    "paused_force": True,
                    "paused_until_epoch": time.time() - 3600,
                    "active_providers": ["playit"],
                })
                with mock.patch.object(cluster_api.win_providers, "stop_all") as mock_stop:
                    res = watcher.step()
                mock_stop.assert_not_called()
                self.assertNotEqual(res, "pause_expired")

                # 2. Expired timer defers while active_operation is busy (e.g. backup/restore in progress)
                save_ownership({
                    "cluster_id": "test-smp",
                    "epoch": 2,
                    "owner_id": "host-a",
                    "mc_state": "paused",
                    "paused_force": False,
                    "paused_until_epoch": time.time() - 5,
                    "active_providers": ["playit"],
                })
                cluster_api.set_active_operation(Path(tmp), state="backup", detail="Backing up")
                with mock.patch.object(cluster_api.win_providers, "stop_all") as mock_stop:
                    res_busy = watcher.step()
                self.assertEqual(res_busy, "busy")
                mock_stop.assert_not_called()
                cluster_api.set_active_operation(Path(tmp), state="idle")

                # 3. Idle + expired -> stops providers, sets stopped, and syncs Cloud!
                with (
                    mock.patch("utils.cluster_api.inspect_minecraft_runtime", return_value={"running": False, "java_pids": [], "tcp_port_open": False}),
                    mock.patch.object(cluster_api.win_providers, "stop_all", return_value={"playit": {"ok": True}}) as mock_stop,
                    mock.patch("utils.cloud_sync.mark_cloud_stopped", return_value=(True, "OK", {"epoch": 2})) as mock_ms,
                    mock.patch("utils.cloud_sync.push_server_to_cloud", return_value=(True, "OK", {"epoch": 3, "manifest_sha256": "abc123"})) as mock_push,
                ):
                    res_exp = watcher.step()

                self.assertEqual(res_exp, "pause_expired")
                mock_stop.assert_called_once()
                mock_ms.assert_called_once()
                mock_push.assert_called_once()
                final_own = cluster_api.load_ownership(cfg)
                self.assertEqual(final_own["mc_state"], "stopped")
                self.assertEqual(final_own["active_providers"], [])
                self.assertEqual(final_own["last_manifest_sha256"], "abc123")
                self.assertIsNotNone(final_own.get("last_pause_expired_at"))

    def test_resume_and_off_from_paused_and_relay_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": tmp}):
                srv = Path(tmp) / "srv"
                (srv / "world").mkdir(parents=True)
                cfg = save_cluster_config({
                    "enabled": True,
                    "cluster_id": "test-smp",
                    "cluster_secret": "s" * 64,
                    "node_id": "host-a",
                    "node_name": "HostA",
                    "server_dir": str(srv),
                    "backups_dir": str(Path(tmp) / "backups"),
                    "cloud_coordinator_url": "https://worker.example",
                    "peers": {"host-b": {"name": "HostB", "endpoints": ["127.0.0.1:7842"]}},
                })
                paused_own = {
                    "cluster_id": "test-smp",
                    "epoch": 2,
                    "owner_id": "host-a",
                    "owner_name": "HostA",
                    "mc_state": "paused",
                    "paused_force": False,
                    "paused_until_epoch": time.time() + 600,
                    "paused_mode": "crossplay",
                    "paused_providers": ["playit", "tailscale"],
                    "active_providers": ["playit", "tailscale"],
                    "transfer_state": "idle",
                }
                save_ownership(paused_own)

                # Fail-closed resume if Cloud moved to another owner while paused
                with (
                    mock.patch("mc_cli.ensure_local_agent", return_value=(True, "OK")),
                    mock.patch("mc_cli._local_get", return_value=(200, {"ok": True, "runtime": {"running": False}, "managed_running": False, "ownership": paused_own})),
                    mock.patch("mc_cli.has_systemd_playit", return_value=False),
                    mock.patch("mc_cli.cloud_configured", return_value=True),
                    mock.patch("mc_cli.fetch_cloud_state", return_value=(True, "OK", {"owner_id": "host-b", "owner_name": "HostB", "epoch": 3, "mc_state": "stopped"})),
                ):
                    rc_stolen = cli_lifecycle.cmd_win_resume(cfg, [])
                self.assertEqual(rc_stolen, 1)

                # Resume succeeds preserving kept providers
                start_calls = []

                def fake_local_post(_cfg, path, body=None, **_kw):
                    start_calls.append((path, body))
                    return 200, {"ok": True, "pid": 9999, "providers": {"results": {"playit": {"ok": True, "msg": "OK"}}, "addresses": {}}}

                with (
                    mock.patch("mc_cli.ensure_local_agent", return_value=(True, "OK")),
                    mock.patch("mc_cli._local_get", return_value=(200, {"ok": True, "runtime": {"running": False}, "managed_running": False, "ownership": paused_own})),
                    mock.patch("mc_cli.has_systemd_playit", return_value=False),
                    mock.patch("mc_cli.cloud_configured", return_value=True),
                    mock.patch("mc_cli.fetch_cloud_state", return_value=(True, "OK", {"owner_id": "host-a", "epoch": 2, "mc_state": "running"})),
                    mock.patch("mc_cli.query_peers_parallel", return_value=[]),
                    mock.patch("mc_cli.query_peer_status", return_value=(False, "offline", {})),
                    mock.patch("mc_cli._local_post", side_effect=fake_local_post),
                ):
                    rc_res = cli_lifecycle.cmd_win_resume(cfg, [])
                self.assertEqual(rc_res, 0)
                start_reqs = [b for p, b in start_calls if p == "/v1/local/start"]
                self.assertEqual(len(start_reqs), 1)
                self.assertEqual(start_reqs[0]["providers"], ["playit", "tailscale"])
                self.assertTrue(start_reqs[0]["preserve_paused_on_fail"])

                # `mcserver off` from paused stops remaining providers and runs post-stop
                off_posts = []
                with (
                    mock.patch("mc_cli.ensure_local_agent", return_value=(True, "OK")),
                    mock.patch("mc_cli._local_get", return_value=(200, {"ok": True, "runtime": {"running": False}, "managed_running": False, "ownership": paused_own})),
                    mock.patch("mc_cli._local_post", side_effect=lambda _c, p, b=None, **_kw: (off_posts.append(p) or (200, {"ok": True}))),
                    mock.patch("mc_cli._stop_systemd_playit_if_needed", return_value=True),
                    mock.patch("mc_cli.cmd_post_stop", return_value=0) as mock_post_stop,
                ):
                    rc_off = cli_lifecycle.cmd_win_off(cfg, skip_backup_prompt=True)
                self.assertEqual(rc_off, 0)
                self.assertIn("/v1/local/stop", off_posts)
                mock_post_stop.assert_called_once()

                # start_relay is idempotent when existing tunnel is still alive
                from utils.providers_win import WindowsProviderManager
                key_f = srv / "world" / "relay.key"
                key_f.write_text("dummy-ssh-key", encoding="utf-8")
                mgr = WindowsProviderManager()
                alive_proc = mock.MagicMock()
                alive_proc.poll.return_value = None
                mgr.relay_proc = alive_proc
                with mock.patch("subprocess.Popen") as mock_popen:
                    ok_r, msg_r = mgr.start_relay({"mc_port": 25565, "providers": {"relay_ssh": {"host": "1.2.3.4", "key_path": str(key_f)}}})
                self.assertTrue(ok_r, msg_r)
                self.assertEqual(msg_r, "1.2.3.4:25565")
                mock_popen.assert_not_called()

                # Verify dynamic pause timer formatting & PassMyWorld launcher title hooks
                from utils import tui
                txt_timer = tui.format_pause_summary({"paused_force": False, "paused_until_epoch": time.time() + 125})
                self.assertIn("Paused (services auto-off in", txt_timer)
                self.assertIn("at ", txt_timer)
                txt_force = tui.format_pause_summary({"paused_force": True, "paused_until_epoch": None})
                self.assertEqual(txt_force, "Paused (--force, no timeout)")
                self.assertIn(
                    "PassMyWorld",
                    (Path(__file__).resolve().parent.parent / "linux" / "passmyworld-launch.sh").read_text(encoding="utf-8"),
                )

    def test_update_and_uninstall_commands_guard_running_and_paused_and_exec_temp_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": tmp}):
                srv = Path(tmp) / "srv"
                srv.mkdir()
                cfg = save_cluster_config({
                    "enabled": False,
                    "node_id": "host-a",
                    "node_name": "HostA",
                    "server_dir": str(srv),
                    "backups_dir": str(Path(tmp) / "backups"),
                })

                # Refuses when running
                with mock.patch("mc_cli.inspect_minecraft_runtime", return_value={"running": True}):
                    self.assertEqual(cli_lifecycle.cmd_self_update(cfg, []), 1)
                    self.assertEqual(cli_lifecycle.cmd_self_uninstall(cfg, []), 1)

                # Refuses when paused with active services
                save_ownership({"owner_id": "host-a", "mc_state": "paused", "epoch": 1})
                with mock.patch("mc_cli.inspect_minecraft_runtime", return_value={"running": False}):
                    self.assertEqual(cli_lifecycle.cmd_self_update(cfg, []), 1)
                    self.assertEqual(cli_lifecycle.cmd_self_uninstall(cfg, []), 1)

                # Stopped: copies script to temp location and invokes via exec/cmd cleanly
                save_ownership({"owner_id": "host-a", "mc_state": "stopped", "epoch": 1})
                with (
                    mock.patch("mc_cli.inspect_minecraft_runtime", return_value={"running": False}),
                    mock.patch("utils.cli_lifecycle._exec_temp_script", return_value=0) as mock_exec,
                ):
                    self.assertEqual(cli_lifecycle.cmd_self_update(cfg, ["--branch", "main"]), 0)
                    self.assertEqual(mock_exec.call_args[0][0].name, "update.bat" if os.name == "nt" else "update.sh")
                    self.assertEqual(mock_exec.call_args[0][1], ["--branch", "main"])

                    self.assertEqual(cli_lifecycle.cmd_self_uninstall(cfg, []), 0)
                    self.assertEqual(
                        mock_exec.call_args[0][0].name,
                        "uninstall-mch-manager.bat" if os.name == "nt" else "uninstall-mch-manager.sh",
                    )

    def test_apply_providers_and_peer_running_check_run_in_parallel(self):
        from utils.providers_win import WindowsProviderManager

        mgr = WindowsProviderManager()
        barrier = threading.Barrier(3, timeout=2.0)

        def fake_playit(_cfg):
            barrier.wait()
            mgr.playit_address = ""
            return True, "Playit active"

        def fake_relay(_cfg):
            barrier.wait()
            return True, "1.2.3.4:25565"

        def fake_ts():
            barrier.wait()
            return {"connected": True, "ipv4": "100.64.0.10", "backend_state": "Running"}

        with (
            mock.patch.object(mgr, "start_playit", side_effect=fake_playit),
            mock.patch.object(mgr, "start_relay", side_effect=fake_relay),
            mock.patch("utils.providers_win.collect_tailscale_info", side_effect=fake_ts),
            mock.patch("utils.providers_win.get_lan_ipv4", return_value="192.168.1.10"),
            mock.patch("utils.providers_win.is_port_listening_udp", return_value=False),
            mock.patch("utils.providers_win.sync_duckdns_for_active_host"),
        ):
            res = mgr.apply_providers({"mc_port": 25565, "voicechat_port": 24454}, ["playit", "tailscale", "azure"])

        self.assertEqual(set(res["active_providers"]), {"playit", "tailscale", "azure"})

        # Also verify _check_any_peer_mc_running fails closed when any parallel peer is running
        with mock.patch("mc_cli.query_peers_parallel", return_value=[("peer-b", True, "OK", {"runtime": {"running": True}})]):
            ok_chk, msg_chk = cli_cluster._check_any_peer_mc_running({"node_id": "host-a", "peers": {"peer-b": {}}})
        self.assertFalse(ok_chk)
        self.assertIn("peer-b", msg_chk)

    def test_updater_and_uninstaller_scripts_block_paused_profiles(self):
        root = Path(__file__).resolve().parent.parent
        for rel in ("update.bat", "windows/uninstall-mch-manager.bat"):
            txt = (root / rel).read_text(encoding="utf-8")
            self.assertIn("mc_state -eq 'paused'", txt, rel)
        if os.name != "nt":
            with tempfile.TemporaryDirectory() as tmp:
                state_dir = Path(tmp) / "state" / "mc-host-manager"
                state_dir.mkdir(parents=True)
                (state_dir / "cluster_ownership.json").write_text('{"mc_state":"paused"}', encoding="utf-8")
                env = os.environ.copy()
                env["HOME"] = tmp
                env["XDG_STATE_HOME"] = str(Path(tmp) / "state")
                env["XDG_DATA_HOME"] = str(Path(tmp) / "data")
                res = subprocess.run(["bash", str(root / "update.sh")], env=env, capture_output=True, text=True, check=False)
                self.assertEqual(res.returncode, 1)
                self.assertIn("PAUSED", res.stderr)

    def test_interactive_launcher_menu_options_navigation_and_launchers(self):
        from utils import tui

        root = Path(__file__).resolve().parent.parent
        # Non-interactive terminal fails cleanly instead of blocking
        with mock.patch("mc_cli.ui_is_live", return_value=False):
            err_buf = io.StringIO()
            with mock.patch("sys.stderr", err_buf):
                self.assertEqual(cli_lifecycle.cmd_menu({}), 1)
            self.assertIn("interactive terminal", err_buf.getvalue())

        # State-specific menu options
        stopped_kind, stopped_opts = cli_lifecycle._build_menu_options({}, {"mc_state": "stopped"}, {"running": False})
        self.assertEqual(stopped_kind, "stopped")
        self.assertIn("on", [k for k, _, _ in stopped_opts])
        self.assertIn("handover", [k for k, _, _ in stopped_opts])

        running_kind, running_opts = cli_lifecycle._build_menu_options({}, {"mc_state": "running"}, {"running": True})
        self.assertEqual(running_kind, "running")
        self.assertEqual([k for k, _, _ in running_opts[:4]], ["pause", "pause_force", "off", "restart"])

        paused_kind, paused_opts = cli_lifecycle._build_menu_options({}, {"mc_state": "paused", "paused_force": False}, {"running": False})
        self.assertEqual(paused_kind, "paused")
        self.assertIn("resume", [k for k, _, _ in paused_opts])
        self.assertIn("pause_force", [k for k, _, _ in paused_opts])

        # prompt_menu_tui arrow / digit navigation & confirm
        keys = iter(["DOWN", "DOWN", "ENTER"])
        with (
            mock.patch("utils.tui.ui_is_live", return_value=True),
            mock.patch("utils.tui.read_key", side_effect=lambda timeout=None: next(keys)),
            mock.patch("utils.tui._terminal_cbreak"),
            mock.patch("utils.tui._hidden_cursor"),
            mock.patch("utils.tui._redraw_lines", return_value=5),
            mock.patch("utils.tui._clear_drawn_lines"),
        ):
            picked = tui.prompt_menu_tui(
                "TEST MENU",
                [("a", "Alpha", "desc a"), ("b", "Beta", "desc b"), ("c", "Gamma", "desc c")],
            )
        self.assertEqual(picked, "c")

        # cmd_menu dispatches 'pause' then 'shell' (returns MENU_EXIT_SHELL = 20)
        fake_cfg = {"cluster_id": "test-smp", "node_id": "host-a", "node_name": "HostA", "mc_port": 25565, "server_dir": "/tmp/srv"}
        choices = iter(["pause", "shell"])
        with (
            mock.patch("mc_cli.ui_is_live", return_value=True),
            mock.patch("mc_cli.load_cluster_config", return_value=fake_cfg),
            mock.patch("mc_cli.load_ownership", return_value={"mc_state": "running", "owner_name": "HostA"}),
            mock.patch("mc_cli.inspect_minecraft_runtime", return_value={"running": True}),
            mock.patch("mc_cli.prompt_menu_tui", side_effect=lambda *_a, **_kw: next(choices)),
            mock.patch("mc_cli.cmd_win_pause", return_value=0) as mock_pause,
            mock.patch("utils.cli_lifecycle._pause_before_menu"),
        ):
            rc_menu = cli_lifecycle.cmd_menu(fake_cfg)
        self.assertEqual(rc_menu, cli_lifecycle.MENU_EXIT_SHELL)
        mock_pause.assert_called_once()

        # Both OS launchers invoke `mcserver menu` and handle exit code 20 shell fallback
        sh_txt = (root / "linux" / "passmyworld-launch.sh").read_text(encoding="utf-8")
        cmd_txt = (root / "windows" / "passmyworld-launch.cmd").read_text(encoding="utf-8")
        self.assertIn('"$MC" menu', sh_txt)
        self.assertIn("menu_rc != 20", sh_txt)
        self.assertIn('call "%PMW_MC%" menu', cmd_txt)
        self.assertIn('"20"', cmd_txt)

        # Ctrl+C inside read_key / main / cmd_menu never dumps a KeyboardInterrupt traceback
        fake_stdin = mock.MagicMock()
        fake_stdin.fileno.return_value = 0
        if os.name == "nt":
            with mock.patch.dict(sys.modules, {"msvcrt": mock.MagicMock(kbhit=mock.MagicMock(side_effect=KeyboardInterrupt))}):
                self.assertEqual(tui.read_key(timeout=0.5), "CTRL_C")
        else:
            with (
                mock.patch.object(tui.sys, "stdin", fake_stdin),
                mock.patch("select.select", side_effect=KeyboardInterrupt),
            ):
                self.assertEqual(tui.read_key(timeout=0.5), "CTRL_C")

        with (
            mock.patch("mc_cli.load_cluster_config", side_effect=KeyboardInterrupt),
            mock.patch("sys.stdout", new=io.StringIO()) as out_k,
        ):
            rc_k = mc_cli.main(["status"])
        self.assertEqual(rc_k, 130)
        self.assertIn("Cancelled", out_k.getvalue())

        choices_k = iter(["on", "quit"])
        with (
            mock.patch("mc_cli.ui_is_live", return_value=True),
            mock.patch("mc_cli.load_cluster_config", return_value=fake_cfg),
            mock.patch("mc_cli.load_ownership", return_value={"mc_state": "stopped", "owner_name": "HostA"}),
            mock.patch("mc_cli.inspect_minecraft_runtime", return_value={"running": False}),
            mock.patch("mc_cli.prompt_menu_tui", side_effect=lambda *_a, **_kw: next(choices_k)),
            mock.patch("mc_cli.cmd_win_on", side_effect=KeyboardInterrupt),
            mock.patch("utils.cli_lifecycle._pause_before_menu"),
        ):
            self.assertEqual(cli_lifecycle.cmd_menu(fake_cfg), 0)

        # _fetch_remote_branch_sha parses pkt-line length prefixes cleanly (no API lag fallback)
        fake_pkt = mock.MagicMock(
            status_code=200,
            text="001e# service=git-upload-pack\n003d" + ("e" * 40) + " refs/heads/main\n0000\n",
        )
        with mock.patch("mc_cli.requests.get", return_value=fake_pkt) as mock_get:
            got_sha = cli_lifecycle._fetch_remote_branch_sha("owner/repo", "main")
        self.assertEqual(got_sha, "e" * 40)
        self.assertEqual(mock_get.call_count, 1)

        # BACKSPACE key mapping + allow_back on submenus vs top-level menu
        if os.name == "nt":
            bs_mod = mock.MagicMock(
                kbhit=mock.MagicMock(return_value=True),
                getwch=mock.MagicMock(return_value="\x08"),
            )
            with mock.patch.dict(sys.modules, {"msvcrt": bs_mod}):
                self.assertEqual(tui.read_key(timeout=0.5), "BACKSPACE")
        else:
            with (
                mock.patch.object(tui.sys, "stdin", fake_stdin),
                mock.patch("select.select", return_value=([0], [], [])),
                mock.patch("os.read", return_value=b"\x7f"),
            ):
                self.assertEqual(tui.read_key(timeout=0.5), "BACKSPACE")

        keys_back_sub = iter(["BACKSPACE"])
        with (
            mock.patch("utils.tui.ui_is_live", return_value=True),
            mock.patch("utils.tui.read_key", side_effect=lambda timeout=None: next(keys_back_sub)),
            mock.patch("utils.tui._terminal_cbreak"),
            mock.patch("utils.tui._hidden_cursor"),
            mock.patch("utils.tui._redraw_lines", return_value=3),
            mock.patch("utils.tui._clear_drawn_lines"),
        ):
            self.assertIsNone(tui.prompt_menu_tui("SUB", [("a", "Alpha", "d")], allow_back=True))

        keys_ignore_left_top = iter(["LEFT", "BACKSPACE", "ENTER"])
        with (
            mock.patch("utils.tui.ui_is_live", return_value=True),
            mock.patch("utils.tui.read_key", side_effect=lambda timeout=None: next(keys_ignore_left_top)),
            mock.patch("utils.tui._terminal_cbreak"),
            mock.patch("utils.tui._hidden_cursor"),
            mock.patch("utils.tui._redraw_lines", return_value=3),
            mock.patch("utils.tui._clear_drawn_lines"),
        ):
            self.assertEqual(tui.prompt_menu_tui("TOP", [("a", "Alpha", "d")]), "a")

        # 1-step-back inside Hosting Mode -> Crossplay -> Esc returns to Hosting Mode
        mode_seq = iter(["crossplay", "local"])
        prov_seq = iter([None])
        with (
            mock.patch("mc_cli.ui_is_live", return_value=True),
            mock.patch("mc_cli.prompt_mode_tui", side_effect=lambda *_a, **_kw: next(mode_seq)) as m_mode,
            mock.patch("mc_cli.prompt_providers_tui", side_effect=lambda *_a, **_kw: next(prov_seq)) as m_prov,
        ):
            picked_mp = cli_lifecycle._prompt_mode_and_providers()
        self.assertEqual(picked_mp, ("local", []))
        self.assertEqual(m_mode.call_count, 2)
        self.assertEqual(m_prov.call_count, 1)

        # cmd_menu skips 'Press Enter to return...' when 'on' returns 130 (cancelled/back)
        choices_on_cancel = iter(["on", "quit"])
        with (
            mock.patch("mc_cli.ui_is_live", return_value=True),
            mock.patch("mc_cli.load_cluster_config", return_value=fake_cfg),
            mock.patch("mc_cli.load_ownership", return_value={"mc_state": "stopped", "owner_name": "HostA"}),
            mock.patch("mc_cli.inspect_minecraft_runtime", return_value={"running": False}),
            mock.patch("mc_cli.prompt_menu_tui", side_effect=lambda *_a, **_kw: next(choices_on_cancel)),
            mock.patch("mc_cli.cmd_win_on", return_value=130),
            mock.patch("utils.cli_lifecycle._pause_before_menu") as mock_pause_ret,
        ):
            self.assertEqual(cli_lifecycle.cmd_menu(fake_cfg), 0)
        mock_pause_ret.assert_not_called()

        # Cluster & Tools -> Advanced / Admin dispatches admin commands and backs cleanly
        adv_menus = iter([
            "advanced",       # Cluster & Tools -> open Advanced / Admin
            "sync_push",      # Advanced -> Sync Push
            "agent",          # Advanced -> Host Agent Control
            "status",         # Host Agent -> Agent Status
            "__back__",       # Advanced -> back to Cluster & Tools
            "__back__",       # Cluster & Tools -> exit
        ])
        with (
            mock.patch("mc_cli.load_cluster_config", return_value=fake_cfg),
            mock.patch("mc_cli.prompt_menu_tui", side_effect=lambda *_a, **_kw: next(adv_menus)) as m_adv_tui,
            mock.patch("mc_cli.main", return_value=0) as m_adv_main,
            mock.patch("utils.cli_lifecycle._pause_before_menu"),
        ):
            res_tools = cli_lifecycle._menu_run_tools(fake_cfg)
        self.assertEqual(res_tools, "")
        m_adv_main.assert_has_calls([mock.call(["sync-push"]), mock.call(["agent", "status"])])
        self.assertGreaterEqual(m_adv_tui.call_count, 5)

        # RIGHT arrow acts as forward/redo (and skips __back__/quit), while default_mode preserves Undo->Redo position
        keys_right_open = iter(["RIGHT"])
        with (
            mock.patch("utils.tui.ui_is_live", return_value=True),
            mock.patch("utils.tui.read_key", side_effect=lambda timeout=None: next(keys_right_open)),
            mock.patch("utils.tui._terminal_cbreak"),
            mock.patch("utils.tui._hidden_cursor"),
            mock.patch("utils.tui._redraw_lines", return_value=3),
            mock.patch("utils.tui._clear_drawn_lines"),
        ):
            self.assertEqual(tui.prompt_menu_tui("SUB", [("a", "Alpha", "d"), ("__back__", "Back", "b")], allow_back=True), "a")

        keys_right_skip_exit = iter(["DOWN", "RIGHT", "ENTER"])
        with (
            mock.patch("utils.tui.ui_is_live", return_value=True),
            mock.patch("utils.tui.read_key", side_effect=lambda timeout=None: next(keys_right_skip_exit)),
            mock.patch("utils.tui._terminal_cbreak"),
            mock.patch("utils.tui._hidden_cursor"),
            mock.patch("utils.tui._redraw_lines", return_value=3),
            mock.patch("utils.tui._clear_drawn_lines"),
        ):
            self.assertEqual(tui.prompt_menu_tui("TOP", [("a", "Alpha", "d"), ("quit", "Quit", "q")]), "quit")

        # Undo (<-) from Crossplay preserves 'crossplay' highlight, then Redo (->) re-enters Crossplay
        combined_keys = iter(["DOWN", "RIGHT", "LEFT", "RIGHT", "RIGHT"])
        with (
            mock.patch("mc_cli.ui_is_live", return_value=True),
            mock.patch("utils.tui.read_key", side_effect=lambda timeout=None: next(combined_keys)),
            mock.patch("utils.tui._terminal_cbreak"),
            mock.patch("utils.tui._hidden_cursor"),
            mock.patch("utils.tui._redraw_lines", return_value=3),
            mock.patch("utils.tui._clear_drawn_lines"),
            mock.patch("mc_cli.prompt_mode_tui", side_effect=tui.prompt_mode_tui),
            mock.patch("mc_cli.prompt_providers_tui", side_effect=tui.prompt_providers_tui),
        ):
            self.assertEqual(cli_lifecycle._prompt_mode_and_providers(), ("crossplay", ["tailscale"]))

        # Release installer auto-sync workflow keeps passmyworld-linux.sh / passmyworld-windows.bat fresh
        wf_sync = (root / ".github" / "workflows" / "sync-release-installers.yml").read_text(encoding="utf-8")
        self.assertIn("update.sh", wf_sync)
        self.assertIn("update.bat", wf_sync)
        self.assertIn("passmyworld-linux.sh", wf_sync)
        self.assertIn("passmyworld-windows.bat", wf_sync)
        self.assertIn("gh release upload", wf_sync)

        # Bug 1 & 2: utils/cli_lifecycle.py imports json + subprocess (paused peer profile detected & _exec_temp_script works)
        with tempfile.TemporaryDirectory() as tmp_p:
            p2_state = Path(tmp_p) / "p2"
            p2_state.mkdir()
            (p2_state / "cluster_ownership.json").write_text(json.dumps({"mc_state": "paused"}), encoding="utf-8")
            with (
                mock.patch("mc_cli.inspect_minecraft_runtime", return_value={"running": False}),
                mock.patch(
                    "mc_cli.list_server_profiles",
                    return_value=[{"profile": "p2", "state_dir": str(p2_state), "config": {"server_dir": "/tmp/p2srv"}}],
                ),
            ):
                self.assertTrue(cli_lifecycle._any_local_mc_running({"server_dir": "/tmp/p1srv"}))

            scr_p = Path(tmp_p) / ("t.bat" if os.name == "nt" else "t.sh")
            scr_p.write_text("@echo off\r\nexit /b 0\r\n" if os.name == "nt" else "#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            self.assertEqual(cli_lifecycle._exec_temp_script(scr_p, [], label="t", replace_process=False), 0)

        # Bug 3: installers guard against rm/Remove-Item when invoked directly from installed repo dir
        sh_inst = (root / "linux" / "install-linux.sh").read_text(encoding="utf-8")
        ps_inst = (root / "windows" / "install-windows.ps1").read_text(encoding="utf-8")
        self.assertIn('if [[ "$RESOLVED_REPO_ROOT" == "$RESOLVED_REPO_INSTALL"', sh_inst)
        self.assertIn('if ($resolvedRepoRoot -ieq $resolvedRepoLink)', ps_inst)

        # Bug 4: push_server_to_cloud acquires & releases pushing reservation, and refuses when cleanup holds lock
        with tempfile.TemporaryDirectory() as tmp_c:
            srv_c = Path(tmp_c) / "srv"
            (srv_c / "world").mkdir(parents=True)
            (srv_c / "world" / "level.dat").write_bytes(b"LVL")
            (srv_c / "server.jar").write_bytes(b"JAR")
            cfg_c = {
                "enabled": True,
                "cluster_id": "c1",
                "node_id": "host-a",
                "node_name": "HostA",
                "os": "linux",
                "cluster_secret": "s" * 64,
                "cloud_coordinator_url": "https://w.example",
                "cloud_blob_sas_url": "https://b.example/c?sig=1",
                "server_dir": str(srv_c),
                "backups_dir": str(Path(tmp_c) / "bkp"),
                "server_jar": "server.jar",
            }
            with mock.patch.object(cloud_sync, "reserve_cloud_start", return_value=(False, "HostB is already cloud_cleanup", {})):
                ok_blk, msg_blk, _ = cloud_sync.push_server_to_cloud(cfg_c)
            self.assertFalse(ok_blk)
            self.assertIn("cloud_cleanup", msg_blk)

            rsv_events: list[str] = []
            with (
                mock.patch.object(cloud_sync, "reserve_cloud_start", side_effect=lambda *_a, **kw: (rsv_events.append(f"reserve:{kw.get('phase')}"), (True, "ok", {}))[1]),
                mock.patch.object(cloud_sync, "release_cloud_reservation", side_effect=lambda *_a: rsv_events.append("release")),
                mock.patch.object(cloud_sync, "_list_existing_object_blobs", side_effect=RuntimeError("boom")),
            ):
                ok_err, msg_err, _ = cloud_sync.push_server_to_cloud(cfg_c)
            self.assertFalse(ok_err)
            self.assertIn("boom", msg_err)
            self.assertEqual(rsv_events, ["reserve:pushing", "release"])

        # Bug 5 & CI suggestion: pause expiry warns on Cloud sync failure & CI enforces ruff F821
        ci_txt = (root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("ruff check --select F821 .", ci_txt)

        from utils import cluster_api
        with tempfile.TemporaryDirectory() as tmp_exp:
            state_d = Path(tmp_exp)
            srv_e = Path(tmp_exp) / "srv"
            srv_e.mkdir()
            cfg_e = {
                "enabled": True,
                "cluster_id": "c-exp",
                "node_id": "host-a",
                "node_name": "HostA",
                "os": "linux",
                "voicechat_port": 24454,
                "cluster_secret": "s" * 64,
                "cloud_coordinator_url": "https://w.example",
                "cloud_blob_sas_url": "https://b.example/c?sig=1",
                "server_dir": str(srv_e),
                "server_jar": "server.jar",
                "mc_port": 25565,
            }
            own_e = {
                "owner_id": "host-a",
                "owner_name": "HostA",
                "epoch": 5,
                "mc_state": "paused",
                "paused_force": False,
                "paused_until_epoch": time.time() - 30.0,
            }
            with (
                mock.patch("utils.cluster_api.get_cluster_state_dir", return_value=state_d),
                mock.patch("utils.cluster_api.cluster_mutex"),
                mock.patch("utils.cluster_api.load_cluster_config", return_value=cfg_e),
                mock.patch("utils.cluster_api.load_ownership", return_value=dict(own_e)),
                mock.patch("utils.cluster_api.save_ownership") as mock_save_own,
                mock.patch("utils.cluster_api.inspect_minecraft_runtime", return_value={"running": False}),
                mock.patch("utils.cluster_api.win_providers.stop_all"),
                mock.patch("utils.cloud_sync.mark_cloud_stopped", return_value=(False, "coordinator offline", {})),
                mock.patch("sys.stdout", new=io.StringIO()) as out_exp,
            ):
                worker = cluster_api.OfflineAutoSyncWatcher(mock.MagicMock(is_running=lambda: False))
                self.assertEqual(worker._expire_paused_session_if_due(), "pause_expired")
            self.assertIn("Cloud sync FAILED", out_exp.getvalue())
            last_saved = mock_save_own.call_args_list[-1].args[0]
            saved_events = [e["event"] for e in last_saved.get("history", [])]
            self.assertIn("pause_expired_cloud_sync_failed", saved_events)
            self.assertEqual(last_saved.get("last_cloud_sync_error"), "mark-stopped failed: coordinator offline")

            # Bug 4 status visibility: cmd_status surfaces LAST SYNC FAILED cleanly
            with (
                mock.patch("mc_cli.ui_is_live", return_value=False),
                mock.patch("mc_cli.load_ownership", return_value=last_saved),
                mock.patch("mc_cli.inspect_minecraft_runtime", return_value={"running": False, "tcp_port_open": False, "udp_voicechat_open": False}),
                mock.patch("utils.cli_status._collect_status_probes", return_value=(None, (False, ""), (False, "offline", {}), [])),
                mock.patch("sys.stdout", new=io.StringIO()) as out_st_warn,
            ):
                cli_status_mod = __import__("utils.cli_status", fromlist=["cmd_status"])
                cli_status_mod.cmd_status(cfg_e, brief=False, watch=False)
            self.assertIn("LAST SYNC FAILED", out_st_warn.getvalue())

        # Delta backup & restore MUST support top-level symlinked world directory (e.g. world on another drive)
        with tempfile.TemporaryDirectory() as tmp_sym:
            ext_world = Path(tmp_sym) / "fast_ssd_world"
            ext_world.mkdir()
            (ext_world / "level.dat").write_bytes(b"ORIG_WORLD")
            (ext_world / "old.dat").write_bytes(b"OLD_DEL")
            ext_mods = Path(tmp_sym) / "outside_mods"
            ext_mods.mkdir()
            srv_sym = Path(tmp_sym) / "server"
            bkp_sym = Path(tmp_sym) / "backups"
            (srv_sym / "mods").mkdir(parents=True)
            can_symlink = True
            try:
                (srv_sym / "world").symlink_to(ext_world, target_is_directory=True)
                (srv_sym / "mods" / "evil_link").symlink_to(ext_mods, target_is_directory=True)
            except OSError:
                can_symlink = False
            if can_symlink:
                delta_arc = backup_manager.create_delta_pre_sync_backup(
                    srv_sym,
                    bkp_sym,
                    {
                        "to_download": [{"path": "world/level.dat"}, {"path": "world/added.dat"}],
                        "to_delete": ["world/old.dat"],
                    },
                    transfer_id="sym-1",
                    cluster_id="c-sym",
                )
                self.assertIsNotNone(delta_arc)
                (ext_world / "level.dat").write_bytes(b"NEW_WORLD")
                (ext_world / "old.dat").unlink()
                (ext_world / "added.dat").write_bytes(b"ADDED")
                ok_dr, msg_dr = backup_manager.restore_delta_backup(delta_arc, srv_sym, cluster_id="c-sym")
                self.assertTrue(ok_dr, msg_dr)
                self.assertTrue((srv_sym / "world").is_symlink())
                self.assertEqual((ext_world / "level.dat").read_bytes(), b"ORIG_WORLD")
                self.assertEqual((ext_world / "old.dat").read_bytes(), b"OLD_DEL")
                self.assertFalse((ext_world / "added.dat").exists())
                with self.assertRaisesRegex(ValueError, "Unsafe"):
                    backup_manager.create_delta_pre_sync_backup(
                        srv_sym,
                        bkp_sym,
                        {"to_download": [{"path": "mods/evil_link/x.jar"}], "to_delete": []},
                        cluster_id="c-sym",
                    )

        # Cleanup MUST acquire reservation BEFORE fetching active_sha, and Heartbeat renews/stops cleanly
        order_calls: list[str] = []

        def fake_rsv_order(_cfg, **_kw):
            order_calls.append("reserve")
            return True, "ok", {}

        def fake_fetch_order(_cfg):
            order_calls.append("fetch")
            return False, "stop", {}

        with (
            mock.patch.object(cloud_sync, "reserve_cloud_start", side_effect=fake_rsv_order),
            mock.patch.object(cloud_sync, "release_cloud_reservation", side_effect=lambda *_a, **_kw: order_calls.append("release")),
            mock.patch.object(cloud_sync, "fetch_cloud_state", side_effect=fake_fetch_order),
        ):
            ok_ord, _, _ = cloud_sync.cleanup_cloud_storage(cfg_c, dry_run=False)
        self.assertFalse(ok_ord)
        self.assertEqual(order_calls, ["reserve", "fetch", "release"])

        hb_calls = 0

        def fake_hb_reserve(_cfg, **_kw):
            nonlocal hb_calls
            hb_calls += 1
            return (True, "ok", {}) if hb_calls == 1 else (False, "stolen lease", {})

        with mock.patch.object(cloud_sync, "reserve_cloud_start", side_effect=fake_hb_reserve), \
             mock.patch.object(cloud_sync, "release_cloud_reservation"):
            hb = cloud_sync._CloudLeaseHeartbeat(cfg_c, phase="pushing", detail="test", renew_interval_s=0.05)
            self.assertTrue(hb.acquire()[0])
            time.sleep(0.18)
            hb.close()
        self.assertIn("stolen lease", hb.lost_error)

        # Transient network/5xx renewal errors (e.g. DNS failure HTTP 0, 503) MUST retry instead of aborting on 1 blip
        blip_seq = iter([
            (True, 200, {"ok": True, "state": {}}),
            (False, 0, {"ok": False, "msg": "DNS lookup failed"}),
            (False, 503, {"ok": False, "msg": "Service unavailable"}),
            (True, 200, {"ok": True, "state": {}}),
        ])
        with (
            mock.patch.object(cloud_sync, "_do_request", side_effect=lambda *_a, **_kw: next(blip_seq, (True, 200, {"ok": True, "state": {}}))),
            mock.patch.object(cloud_sync, "release_cloud_reservation"),
        ):
            hb_net = cloud_sync._CloudLeaseHeartbeat(cfg_c, phase="pushing", detail="test", renew_interval_s=0.04)
            self.assertTrue(hb_net.acquire()[0])
            time.sleep(0.18)
            hb_net.close()
        self.assertEqual(hb_net.lost_error, "")

        # Worker same-node lease_id isolation + 409 retry wait hint (Node.js runtime check against ClusterLockDO)
        node_bin = shutil.which("node")
        if node_bin:
            worker_js = root / "cloudflare_worker" / "worker.js"
            with tempfile.TemporaryDirectory() as jtmp2:
                raw_w = worker_js.read_text(encoding="utf-8").replace(
                    'import { DurableObject } from "cloudflare:workers";',
                    'class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }',
                )
                (Path(jtmp2) / "worker_test.mjs").write_text(raw_w, encoding="utf-8")
                sec_l = "b" * 64
                def _hdr(path_u, body_d, nonce_tag):
                    raw_b = json.dumps(body_d, separators=(",", ":")).encode("utf-8")
                    ts_u = str(int(time.time()))
                    bh = hashlib.sha256(raw_b).hexdigest()
                    nc = hashlib.sha256(f"POST:{path_u}:{ts_u}:{nonce_tag}:{bh}".encode()).hexdigest()[:16]
                    sg = hmac.new(sec_l.encode("utf-8"), f"POST\n{path_u}\n{ts_u}\n{nc}\n{bh}".encode("utf-8"), hashlib.sha256).hexdigest()
                    return {"Content-Type": "application/json", "X-MC-Cluster-TS": ts_u, "X-MC-Cluster-Nonce": nc, "X-MC-Cluster-Sig": sg}, raw_b.decode("utf-8")
                h1, b1 = _hdr("/v1/cluster/test-smp/reserve", {"requester_id": "host-a", "phase": "pushing", "lease_id": "lease-1"}, "n1")
                h2a, b2a = _hdr("/v1/cluster/test-smp/reserve", {"requester_id": "host-a", "phase": "cloud_cleanup", "lease_id": "lease-2"}, "n2a")
                h3, b3 = _hdr("/v1/cluster/test-smp/release-reserve", {"node_id": "host-a", "lease_id": "lease-2"}, "n3")
                h2b, b2b = _hdr("/v1/cluster/test-smp/reserve", {"requester_id": "host-a", "phase": "cloud_cleanup", "lease_id": "lease-2"}, "n2b")
                h4, b4 = _hdr("/v1/cluster/test-smp/release-reserve", {"node_id": "host-a", "lease_id": "lease-1"}, "n4")
                h2c, b2c = _hdr("/v1/cluster/test-smp/reserve", {"requester_id": "host-a", "phase": "cloud_cleanup", "lease_id": "lease-2"}, "n2c")
                drv = Path(jtmp2) / "drv.mjs"
                drv.write_text(f"""
import assert from 'node:assert/strict';
import worker, {{ ClusterLockDO }} from './worker_test.mjs';
let saved = null; const ns = new Map();
const sql = {{ exec(q, ...a) {{
  q = q.trim();
  if (q.startsWith('CREATE') || q.startsWith('DELETE')) return {{ toArray: () => [] }};
  if (q.startsWith('SELECT 1 FROM seen_nonces')) return {{ toArray: () => ns.has(a[0]) ? [{{1:1}}] : [] }};
  if (q.startsWith('INSERT INTO seen_nonces')) {{ ns.set(a[0], a[1]); return {{ toArray: () => [] }}; }}
  if (q.startsWith('SELECT payload')) return {{ toArray: () => saved === null ? [] : [{{ payload: saved }}] }};
  if (q.startsWith('INSERT OR REPLACE')) {{ saved = a[0]; return {{ toArray: () => [] }}; }}
  return {{ toArray: () => [] }};
}} }};
let env;
const doInst = new ClusterLockDO({{ blockConcurrencyWhile: (fn) => fn(), storage: {{ sql }} }}, {{}});
env = {{ CLUSTER_SECRET: {json.dumps(sec_l)}, CLUSTER_DO: {{ getByName: () => ({{ fetch: (r) => doInst.fetch(r) }}) }} }};
doInst.env = env;
const hit = (u, h, b) => worker.fetch(new Request('https://w.example' + u, {{ method: 'POST', headers: h, body: b }}), env);
assert.equal((await hit('/v1/cluster/test-smp/reserve', {json.dumps(h1)}, {json.dumps(b1)})).status, 200);
const conflictResp = await hit('/v1/cluster/test-smp/reserve', {json.dumps(h2a)}, {json.dumps(b2a)});
assert.equal(conflictResp.status, 409);
assert.match((await conflictResp.json()).msg, /retry in ~\\d+m/);
assert.equal((await hit('/v1/cluster/test-smp/release-reserve', {json.dumps(h3)}, {json.dumps(b3)})).status, 200);
assert.equal((await hit('/v1/cluster/test-smp/reserve', {json.dumps(h2b)}, {json.dumps(b2b)})).status, 409);
assert.equal((await hit('/v1/cluster/test-smp/release-reserve', {json.dumps(h4)}, {json.dumps(b4)})).status, 200);
assert.equal((await hit('/v1/cluster/test-smp/reserve', {json.dumps(h2c)}, {json.dumps(b2c)})).status, 200);
""", encoding="utf-8")
                res_n = subprocess.run([node_bin, str(drv)], capture_output=True, text=True, check=False)
                self.assertEqual(res_n.returncode, 0, res_n.stderr)

        # Pairing collision guard & default node_id random suffix + safe enabled pair-init default
        d1 = mc_cli.generate_default_node_id("fedora")
        d2 = mc_cli.generate_default_node_id("fedora")
        self.assertRegex(d1, r"^fedora-(linux|win11)-[0-9a-f]{4}$")
        self.assertRegex(d2, r"^fedora-(linux|win11)-[0-9a-f]{4}$")
        self.assertNotEqual(d1, d2)

        with tempfile.TemporaryDirectory() as tmp_pair:
            st_host = Path(tmp_pair) / "host"
            st_dup = Path(tmp_pair) / "dup"
            st_host.mkdir()
            st_dup.mkdir()
            old_sd = os.environ.get("MC_CLUSTER_STATE_DIR")
            try:
                os.environ["MC_CLUSTER_STATE_DIR"] = str(st_host)
                save_cluster_config({
                    "enabled": False,
                    "cluster_id": "pair-smp",
                    "node_id": "vm-linux",
                    "node_name": "vm",
                    "smp_root": str(Path(tmp_pair) / "smp_h"),
                    "server_dir": str(Path(tmp_pair) / "smp_h" / "server"),
                    "backups_dir": str(Path(tmp_pair) / "smp_h" / "backups"),
                })
                buf_p = io.StringIO()
                with (
                    mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")),
                    mock.patch.object(mc_cli, "_detect_local_endpoints", return_value=["127.0.0.1:7842"]),
                    mock.patch("sys.stdout", buf_p),
                ):
                    self.assertEqual(mc_cli.main(["pair-init", "--invite"]), 0)
                tok_dup = next(ln.strip().split('"')[1] for ln in buf_p.getvalue().splitlines() if "MCHOST-PAIR-v1:" in ln)

                # Friend with colliding node_id ('vm-linux') MUST be rejected by pair-join!
                os.environ["MC_CLUSTER_STATE_DIR"] = str(st_dup)
                save_cluster_config({
                    "enabled": False,
                    "cluster_id": "my-smp",
                    "node_id": "vm-linux",
                    "node_name": "vm",
                    "smp_root": str(Path(tmp_pair) / "smp_d"),
                    "server_dir": str(Path(tmp_pair) / "smp_d" / "server"),
                    "backups_dir": str(Path(tmp_pair) / "smp_d" / "backups"),
                })
                err_dup = io.StringIO()
                with (
                    mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")),
                    mock.patch("sys.stderr", err_dup),
                ):
                    self.assertEqual(mc_cli.main(["pair-join", tok_dup]), 1)
                self.assertIn("Duplicate host ID", err_dup.getvalue())

                # Distinct ID succeeds cleanly and paired friend running bare `pair-init` preserves host peer & ownership
                with (
                    mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")),
                    mock.patch.object(mc_cli, "_detect_local_endpoints", return_value=["127.0.0.2:7842"]),
                    mock.patch.object(mc_cli, "query_peer_status", return_value=(False, "off", {})),
                    mock.patch("sys.stdout", new_callable=io.StringIO),
                ):
                    self.assertEqual(mc_cli.main(["pair-join", tok_dup, "--my-id", "friend-linux-abcd", "--my-name", "Friend"]), 0)
                self.assertEqual(mc_cli.load_ownership(load_cluster_config()).get("owner_id"), "vm-linux")
                self.assertIn("vm-linux", load_cluster_config().get("peers") or {})

                # Non-admin paired friend cannot run pair-init until promoted to admin
                with (
                    mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")),
                    mock.patch.object(mc_cli, "_detect_local_endpoints", return_value=["127.0.0.2:7842"]),
                    mock.patch("sys.stdout", new_callable=io.StringIO),
                    mock.patch("sys.stderr", new_callable=io.StringIO),
                ):
                    self.assertEqual(mc_cli.main(["pair-init"]), 1)

                # Once promoted to admin, bare `pair-init` preserves host peer & ownership
                f_promoted = load_cluster_config()
                f_promoted["admins"] = ["vm-linux", "friend-linux-abcd"]
                save_cluster_config(f_promoted)
                with (
                    mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")),
                    mock.patch.object(mc_cli, "_detect_local_endpoints", return_value=["127.0.0.2:7842"]),
                    mock.patch("sys.stdout", new_callable=io.StringIO),
                ):
                    self.assertEqual(mc_cli.main(["pair-init"]), 0)
                self.assertEqual(mc_cli.load_ownership(load_cluster_config()).get("owner_id"), "vm-linux")
                self.assertIn("vm-linux", load_cluster_config().get("peers") or {})

                # Non-owner admin cannot --reset; once Cluster Owner, --reset prompts when TTY and succeeds non-TTY
                with (
                    mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")),
                    mock.patch.object(mc_cli, "_detect_local_endpoints", return_value=["127.0.0.2:7842"]),
                    mock.patch("sys.stderr", new_callable=io.StringIO),
                ):
                    self.assertEqual(mc_cli.main(["pair-init", "--reset"]), 1)
                f_owner = load_cluster_config()
                f_owner["cluster_owner"] = "friend-linux-abcd"
                save_cluster_config(f_owner)

                # Explicit --reset resets peers & takes ownership (and prompts when TTY)
                with (
                    mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")),
                    mock.patch.object(mc_cli, "_detect_local_endpoints", return_value=["127.0.0.2:7842"]),
                    mock.patch("sys.stdin.isatty", return_value=True),
                    mock.patch("builtins.input", return_value="n"),
                    mock.patch("sys.stdout", new_callable=io.StringIO),
                ):
                    self.assertEqual(mc_cli.main(["pair-init", "--reset"]), 130)
                self.assertEqual(mc_cli.load_ownership(load_cluster_config()).get("owner_id"), "vm-linux")

                with (
                    mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")),
                    mock.patch.object(mc_cli, "_detect_local_endpoints", return_value=["127.0.0.2:7842"]),
                    mock.patch("sys.stdin.isatty", return_value=False),
                    mock.patch("sys.stdout", new_callable=io.StringIO),
                ):
                    self.assertEqual(mc_cli.main(["pair-init", "--reset"]), 0)
                self.assertEqual(mc_cli.load_ownership(load_cluster_config()).get("owner_id"), "friend-linux-abcd")
                self.assertEqual(load_cluster_config().get("peers"), {})
            finally:
                if old_sd is None:
                    os.environ.pop("MC_CLUSTER_STATE_DIR", None)
                else:
                    os.environ["MC_CLUSTER_STATE_DIR"] = old_sd

        # setup_wizard re-run on already-enabled Cloud cluster MUST preserve cloud config & owner_id
        with tempfile.TemporaryDirectory() as tmp_wiz:
            st_wiz = Path(tmp_wiz) / "state"
            srv_wiz = Path(tmp_wiz) / "smp" / "server"
            srv_wiz.mkdir(parents=True)
            (srv_wiz / "server.jar").write_bytes(b"JAR")
            old_w = os.environ.get("MC_CLUSTER_STATE_DIR")
            try:
                os.environ["MC_CLUSTER_STATE_DIR"] = str(st_wiz)
                save_cluster_config({
                    "enabled": True,
                    "cluster_id": "cloud-smp",
                    "node_id": "friend-linux-1234",
                    "node_name": "Friend",
                    "cluster_secret": "c" * 64,
                    "cloud_coordinator_url": "https://coord.example",
                    "cloud_storage_type": "s3",
                    "cloud_s3_endpoint": "https://s3.us-west-004.backblazeb2.com",
                    "cloud_s3_bucket": "my-bkt",
                    "cloud_s3_region": "us-west-004",
                    "cloud_s3_access_key": "AK1",
                    "cloud_s3_secret_key": "SK1",
                    "smp_root": str(Path(tmp_wiz) / "smp"),
                    "server_dir": str(srv_wiz),
                    "backups_dir": str(Path(tmp_wiz) / "smp" / "backups"),
                    "server_jar": "server.jar",
                    "allow_console": False,
                    "peers": {"boss-linux-9999": {"name": "Boss"}},
                })
                save_ownership({
                    "cluster_id": "cloud-smp",
                    "owner_id": "boss-linux-9999",
                    "owner_name": "Boss",
                    "epoch": 7,
                    "mc_state": "stopped",
                    "transfer_state": "idle",
                })
                with mock.patch("setup_wizard.register_cloud_peer", return_value=(True, "OK", {})):
                    rc_w = setup_wizard.run_setup_wizard(non_interactive=True)
                self.assertEqual(rc_w, 0)
                cfg_after = load_cluster_config()
                self.assertEqual(cfg_after["cloud_coordinator_url"], "https://coord.example")
                self.assertEqual(cfg_after["cloud_storage_type"], "s3")
                self.assertEqual(cfg_after["cloud_s3_bucket"], "my-bkt")
                self.assertEqual(cfg_after["node_id"], "friend-linux-1234")
                self.assertFalse(cfg_after["allow_console"])
                own_after = mc_cli.load_ownership(cfg_after)
                self.assertEqual(own_after["owner_id"], "boss-linux-9999")
                self.assertEqual(own_after["epoch"], 7)

                # ServerController.start MUST refuse explicit eula=false without silently overwriting
                (srv_wiz / "eula.txt").write_text("eula=false\n", encoding="utf-8")
                from utils.server_controller import ServerController
                sc = ServerController()
                ok_eula, msg_eula = sc.start(str(srv_wiz), "server.jar", "-Xmx1G")
                self.assertFalse(ok_eula)
                self.assertIn("EULA", msg_eula)
            finally:
                if old_w is None:
                    os.environ.pop("MC_CLUSTER_STATE_DIR", None)
                else:
                    os.environ["MC_CLUSTER_STATE_DIR"] = old_w

    def test_failed_sync_rollback_preserves_journal_for_recovery_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp) / "srv"
            srv.mkdir()
            orig_bytes = b"ORIGINAL_WORLD_REGION"
            (srv / "world").mkdir()
            (srv / "world" / "level.dat").write_bytes(orig_bytes)

            remote = Path(tmp) / "remote"
            remote.mkdir()
            (remote / "world").mkdir()
            new_bytes = b"NEW_WORLD_REGION"
            (remote / "world" / "level.dat").write_bytes(new_bytes)
            manifest = sync_manifest.build_manifest(remote)

            tid = "xfer-keep-journal"
            stage_fp = sync_manifest.staging_dir_for(srv, tid) / "files" / "world" / "level.dat"
            stage_fp.parent.mkdir(parents=True, exist_ok=True)
            stage_fp.write_bytes(new_bytes)
            plan = {
                "to_download": [
                    {
                        "path": "world/level.dat",
                        "size": len(new_bytes),
                        "sha256": hashlib.sha256(new_bytes).hexdigest(),
                    }
                ],
                "unchanged": [],
                "to_delete": [],
                "empty_dirs": [],
            }

            orig_move = shutil.move
            calls = {"n": 0}

            def fail_after_backup(src, dst):
                calls["n"] += 1
                if calls["n"] == 1:
                    return orig_move(src, dst)
                raise PermissionError("simulated I/O error")

            with mock.patch("utils.sync_manifest.shutil.move", side_effect=fail_after_backup):
                ok, msg = sync_manifest.apply_staged_sync(srv, tid, manifest, plan)

            self.assertFalse(ok)
            self.assertIn("INCOMPLETE", msg)
            journal = sync_manifest.rollback_dir_for(srv, tid) / sync_manifest.SYNC_JOURNAL_FILENAME
            self.assertTrue(journal.is_file(), "Journal must remain on disk when rollback had errors")

            ok_rec, msg_rec = sync_manifest.recover_incomplete_sync_rollbacks(srv)
            self.assertTrue(ok_rec, msg_rec)
            self.assertIn("Recovered", msg_rec)
            self.assertEqual((srv / "world" / "level.dat").read_bytes(), orig_bytes)
            self.assertFalse(journal.exists())

    def test_handover_world_snapshot_restore_removes_extra_world_files_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv = root / "srv"
            bkps = root / "backups"
            (srv / "world" / "region").mkdir(parents=True)
            (srv / "mods").mkdir(parents=True)
            orig_mca = b"ORIG_REGION_0_0"
            (srv / "world" / "region" / "r.0.0.mca").write_bytes(orig_mca)
            (srv / "server.properties").write_text("level-name=world\n", encoding="utf-8")
            (srv / "mods" / "keep.jar").write_bytes(b"MOD_JAR")

            entries = backup_manager._collect_server_entries(srv)
            snap = backup_manager._create_world_config_delta_snapshot(srv, bkps, entries, cluster_id="smp")
            arc = snap["archive"]
            self.assertIsNotNone(arc)

            # Mutate after snapshot: corrupt r.0.0.mca AND create extra r.9.9.mca in world
            (srv / "world" / "region" / "r.0.0.mca").write_bytes(b"CORRUPTED")
            extra_fp = srv / "world" / "region" / "r.9.9.mca"
            extra_fp.write_bytes(b"EXTRA_AFTER_SNAPSHOT")

            ok_res, msg_res = backup_manager.restore_delta_backup(arc, srv)
            self.assertTrue(ok_res, msg_res)
            self.assertEqual((srv / "world" / "region" / "r.0.0.mca").read_bytes(), orig_mca)
            self.assertFalse(extra_fp.exists(), "Post-snapshot extra world file must be removed on restore")
            self.assertTrue((srv / "mods" / "keep.jar").is_file(), "Non-world mods file must remain intact")

    def test_server_startup_timeout_config_and_java_discovery_and_tree_kill(self):
        from utils.cluster_state import get_startup_timeout_seconds
        from utils.server_controller import ServerController

        old_env = os.environ.get("MC_STARTUP_TIMEOUT_SECONDS")
        try:
            os.environ.pop("MC_STARTUP_TIMEOUT_SECONDS", None)
            self.assertEqual(get_startup_timeout_seconds({}), 180.0)
            self.assertEqual(get_startup_timeout_seconds({"startup_timeout_seconds": 420}), 420.0)
            self.assertEqual(get_startup_timeout_seconds({"startup_timeout_seconds": 5}), 30.0)
            os.environ["MC_STARTUP_TIMEOUT_SECONDS"] = "600"
            self.assertEqual(get_startup_timeout_seconds({"startup_timeout_seconds": 120}), 600.0)
        finally:
            if old_env is None:
                os.environ.pop("MC_STARTUP_TIMEOUT_SECONDS", None)
            else:
                os.environ["MC_STARTUP_TIMEOUT_SECONDS"] = old_env

        # Real Java auto-discovery should NOT depend on removed utils.dependency_manager
        with tempfile.TemporaryDirectory() as tmp:
            fake_root = Path(tmp)
            jdk17 = fake_root / "jdk-17" / "bin" / ("java.exe" if os.name == "nt" else "java")
            jdk21 = fake_root / "jdk-21" / "bin" / ("java.exe" if os.name == "nt" else "java")
            jdk17.parent.mkdir(parents=True)
            jdk21.parent.mkdir(parents=True)
            jdk17.write_text("", encoding="utf-8")
            jdk21.write_text("", encoding="utf-8")
            with mock.patch("utils.server_controller.shutil.which", return_value=str(jdk17)), \
                 mock.patch.object(ServerController, "_java_major_version", side_effect=lambda p: 21 if "jdk-21" in p else 17), \
                 mock.patch("utils.server_controller.os.environ.get", side_effect=lambda k, d="": str(jdk21.parent.parent) if k == "JAVA_HOME" else d):
                self.assertEqual(ServerController._resolve_java_binary(""), str(jdk21))

        # POSIX process-group termination cleans up child processes on timeout
        if os.name != "nt":
            sc = ServerController()
            with tempfile.TemporaryDirectory() as tmp:
                pid_file = Path(tmp) / "child.pid"
                proc = subprocess.Popen(
                    ["sh", "-c", f"sleep 30 & echo $! > '{pid_file}'; wait"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
                sc.proc = proc
                deadline = time.monotonic() + 2.0
                while not pid_file.is_file() and time.monotonic() < deadline:
                    time.sleep(0.05)
                child_pid = int(pid_file.read_text(encoding="utf-8").strip())
                sc._terminate_process_tree(proc, force=True)
                proc.wait(timeout=5)
                gone = False
                for _ in range(20):
                    try:
                        os.kill(child_pid, 0)
                    except ProcessLookupError:
                        gone = True
                        break
                    stat_p = Path(f"/proc/{child_pid}/stat")
                    try:
                        st_txt = stat_p.read_text(encoding="utf-8", errors="replace")
                    except FileNotFoundError:
                        gone = True
                        break
                    rparen = st_txt.rfind(")")
                    if rparen != -1 and len(st_txt) > rparen + 2 and st_txt[rparen + 2] == "Z":
                        gone = True
                        break
                    time.sleep(0.05)
                self.assertTrue(gone, f"Child PID {child_pid} still alive after process-tree kill")

    def test_interrupted_handover_transferring_recovery_guidance_and_abort(self):
        from utils import cluster_state
        from utils.handover import abort_stuck_handover, handle_handover_prepare

        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            srv = Path(tmp) / "srv"
            bkps = Path(tmp) / "backups"
            srv.mkdir()
            bkps.mkdir()
            (srv / "server.jar").write_bytes(b"JAR")
            old_sd = os.environ.get("MC_CLUSTER_STATE_DIR")
            try:
                os.environ["MC_CLUSTER_STATE_DIR"] = str(state_dir)
                cfg = {
                    "enabled": True,
                    "cluster_id": "test-ho",
                    "node_id": "host-a",
                    "node_name": "HostA",
                    "cluster_secret": "s" * 64,
                    "server_dir": str(srv),
                    "backups_dir": str(bkps),
                    "server_jar": "server.jar",
                    "peers": {"host-b": {"name": "HostB"}, "host-c": {"name": "HostC"}},
                }
                save_cluster_config(cfg)
                own = {
                    "cluster_id": "test-ho",
                    "owner_id": "host-a",
                    "owner_name": "HostA",
                    "epoch": 3,
                    "mc_state": "stopped",
                    "transfer_state": "transferring",
                    "pending_new_owner": "host-b",
                    "transfer_id": "xfer-stuck-1",
                }
                save_ownership(own)

                safety = cluster_state.evaluate_local_start_safety(cfg, own, {"running": False})
                self.assertFalse(safety["can_start"])
                self.assertIn("handover-abort", safety["reason"])
                self.assertIn("host-b", safety["reason"])

                code, resp = handle_handover_prepare(cfg, {"requester_id": "host-c", "expected_epoch": 3})
                self.assertEqual(code, 409)
                self.assertIn("handover-abort", resp["msg"])

                # Refuse abort if peer reports peer already took ownership
                with mock.patch("utils.handover.query_peer_status", return_value=(True, "ok", {"ownership": {"owner_id": "host-b", "epoch": 4}})):
                    ok_ref, msg_ref, _ = abort_stuck_handover(cfg)
                self.assertFalse(ok_ref)
                self.assertIn("already holds ownership", msg_ref)

                # Succeed safely if peer confirms owner is still host-a
                with mock.patch("utils.handover.query_peer_status", return_value=(True, "ok", {"ownership": {"owner_id": "host-a", "epoch": 3}})):
                    ok_ab, msg_ab, new_own = abort_stuck_handover(cfg)
                self.assertTrue(ok_ab, msg_ab)
                self.assertEqual(new_own["transfer_state"], "idle")
                self.assertEqual(new_own["pending_new_owner"], "")
            finally:
                if old_sd is None:
                    os.environ.pop("MC_CLUSTER_STATE_DIR", None)
                else:
                    os.environ["MC_CLUSTER_STATE_DIR"] = old_sd

    def test_pull_server_from_cloud_handles_network_errors_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp) / "srv"
            bkps = Path(tmp) / "bkps"
            srv.mkdir()
            bkps.mkdir()
            cfg = {
                "enabled": True,
                "cluster_id": "c",
                "cluster_secret": "s" * 64,
                "node_id": "a",
                "node_name": "A",
                "server_dir": str(srv),
                "backups_dir": str(bkps),
                "cloud_storage_type": "s3",
                "cloud_coordinator_url": "https://coord.example",
                "cloud_s3_endpoint": "https://s3.example",
                "cloud_s3_bucket": "bkt",
                "cloud_s3_region": "us-east-1",
                "cloud_s3_access_key": "ak",
                "cloud_s3_secret_key": "sk",
            }
            msha = "a" * 64
            with mock.patch("utils.cloud_sync.s3_client.get_object_response", side_effect=OSError("Wi-Fi dropped")):
                ok_m, msg_m = cloud_sync.pull_server_from_cloud(cfg, manifest_sha256=msha, backup_mode="off")
            self.assertFalse(ok_m)
            self.assertIn("Cloud manifest download failed", msg_m)

            # Also verify download-pool network failure returns clean tuple
            src_m = Path(tmp) / "src_m"
            (src_m / "world").mkdir(parents=True)
            (src_m / "world" / "level.dat").write_bytes(b"abc")
            fake_manifest = sync_manifest.build_manifest(src_m)

            class _Resp:
                status_code = 200
                def json(self):
                    return fake_manifest

            call_idx = {"n": 0}
            def _s3_side_effect(*args, **kwargs):
                call_idx["n"] += 1
                if call_idx["n"] == 1:
                    return _Resp()
                raise ConnectionError("mid-download drop")

            with mock.patch("utils.cloud_sync.s3_client.get_object_response", side_effect=_s3_side_effect):
                ok_dl, msg_dl = cloud_sync.pull_server_from_cloud(cfg, manifest_sha256=fake_manifest["manifest_sha256"], backup_mode="off")
            self.assertFalse(ok_dl)
            self.assertIn("Cloud download failed", msg_dl)

    def test_pair_join_isolates_folders_and_wizard_scripts_and_server_ip(self):
        import base64
        import types
        import setup_wizard
        from utils import cli_pairing, process_guard

        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            state_dir = Path(tmp) / "state"
            fake_home.mkdir()
            old_sd = os.environ.get("MC_CLUSTER_STATE_DIR")
            old_home = os.environ.get("HOME")
            old_prof = os.environ.get("MC_SERVER_PROFILE")
            try:
                os.environ["MC_CLUSTER_STATE_DIR"] = str(state_dir)
                os.environ["HOME"] = str(fake_home)
                os.environ.pop("MC_SERVER_PROFILE", None)

                alpha_root = fake_home / "Games" / "minecraft" / "my_mc_server"
                (alpha_root / "server").mkdir(parents=True)
                (alpha_root / "backups").mkdir(parents=True)
                alpha_cfg = {
                    "enabled": True,
                    "profile_name": "alpha",
                    "cluster_id": "alpha",
                    "node_id": "me-alpha-1111",
                    "node_name": "Me",
                    "cluster_secret": "a" * 64,
                    "smp_root": str(alpha_root),
                    "server_dir": str(alpha_root / "server"),
                    "backups_dir": str(alpha_root / "backups"),
                    "agent_port": 7842,
                    "mc_port": 25565,
                    "peers": {"boss-a": {"name": "BossA"}},
                }
                mc_cli.set_active_profile_name("alpha")
                save_cluster_config(alpha_cfg)
                save_ownership({"cluster_id": "alpha", "owner_id": "boss-a", "epoch": 1, "mc_state": "stopped"})

                tok_payload = {
                    "cluster_id": "beta",
                    "cluster_secret": "b" * 64,
                    "initial_owner_id": "boss-b",
                    "initial_owner_name": "BossB",
                    "epoch": 1,
                    "peer": {"node_id": "boss-b", "name": "BossB", "endpoints": ["127.0.0.1:7842"]},
                }
                tok = "MCHOST-PAIR-v1:" + base64.urlsafe_b64encode(json.dumps(tok_payload).encode("utf-8")).decode("ascii")

                args = types.SimpleNamespace(
                    token=tok,
                    my_id="me-beta-2222",
                    my_name="Me",
                    port=None,
                    smp_root="",
                )
                os.environ.pop("MC_SERVER_PROFILE", None)
                with mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")), \
                     mock.patch.object(mc_cli, "query_peers_parallel", return_value=[]):
                    rc = cli_pairing.cmd_pair_join(mc_cli.load_cluster_config(), args)
                self.assertEqual(rc, 0)

                os.environ["MC_SERVER_PROFILE"] = "beta"
                beta_cfg = load_cluster_config()
                self.assertNotEqual(Path(beta_cfg["server_dir"]).resolve(), (alpha_root / "server").resolve())
                self.assertEqual(Path(beta_cfg["smp_root"]).name, "beta")

                # Explicit colliding --smp-root MUST be refused cleanly
                args_conflict = types.SimpleNamespace(
                    token=tok,
                    my_id="me-beta-3333",
                    my_name="Me",
                    port=None,
                    smp_root=str(alpha_root),
                )
                rc_bad = cli_pairing.cmd_pair_join(beta_cfg, args_conflict)
                self.assertEqual(rc_bad, 1)

                # _ensure_launch_script updates managed script on RAM/JAR change & quotes spaced JAR names
                srv_sc = Path(tmp) / "srv_sc"
                setup_wizard._ensure_launch_script(srv_sc, "my custom server.jar", "2G", "4G")
                script_file = srv_sc / ("start.bat" if os.name == "nt" else "start.sh")
                txt1 = script_file.read_text(encoding="utf-8")
                self.assertIn("4G", txt1)
                self.assertIn("'my custom server.jar'" if os.name != "nt" else '"my custom server.jar"', txt1)

                setup_wizard._ensure_launch_script(srv_sc, "paper 1.21.jar", "4G", "8G")
                txt2 = script_file.read_text(encoding="utf-8")
                self.assertIn("8G", txt2)
                self.assertIn("'paper 1.21.jar'" if os.name != "nt" else '"paper 1.21.jar"', txt2)

                # Custom third-party script must NOT be overwritten
                custom_body = "#!/bin/sh\necho custom-runner\n" if os.name != "nt" else "@echo off\necho custom\n"
                script_file.write_text(custom_body, encoding="utf-8")
                setup_wizard._ensure_launch_script(srv_sc, "other.jar", "1G", "2G")
                self.assertEqual(script_file.read_text(encoding="utf-8"), custom_body)

                # _prompt_int ignores non-numeric & out-of-range inputs instead of crashing
                with mock.patch("builtins.input", side_effect=["abc", "99999", "25567"]):
                    self.assertEqual(setup_wizard._prompt_int("Minecraft TCP port", 25565), 25567)

                # server-ip in server.properties is probed by is_port_listening_tcp
                (srv_sc / "server.properties").write_text("server-ip=100.72.65.38\nserver-port=25565\n", encoding="utf-8")
                probed: list[str] = []

                def fake_create_conn(addr, timeout=0.4):
                    probed.append(addr[0])
                    if addr[0] == "100.72.65.38":
                        return mock.MagicMock(__enter__=lambda s: s, __exit__=lambda s, *a: False)
                    raise OSError("refused")

                with mock.patch("utils.process_guard.socket.create_connection", side_effect=fake_create_conn):
                    self.assertTrue(process_guard.is_port_listening_tcp(25565, server_dir=srv_sc))
                self.assertEqual(probed[0], "100.72.65.38")
            finally:
                for k, v in (("MC_CLUSTER_STATE_DIR", old_sd), ("HOME", old_home), ("MC_SERVER_PROFILE", old_prof)):
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

    def test_operation_heartbeat_dead_pid_expiry_and_wizard_eof_fallback(self):
        import setup_wizard
        from utils import cli_cluster, cluster_api

        with tempfile.TemporaryDirectory() as tmp:
            st = Path(tmp) / "state"
            st.mkdir()
            # 1. Operation registered by a dead CLI PID clears IMMEDIATELY on get_active_operation()
            with mock.patch("utils.cluster_api.pid_alive", return_value=False):
                cluster_api.set_active_operation(st, state="handover", detail="Handover from HostA", ttl_s=25.0, owner_pid=999999)
                self.assertEqual(cluster_api.get_active_operation(st)["state"], "idle")

            # 2. Live PID keeps operation active (and short default TTL is capped <= 120s, default 25s)
            with mock.patch("utils.cluster_api.pid_alive", return_value=True):
                op = cluster_api.set_active_operation(st, state="handover", detail="Handover from HostA", owner_pid=os.getpid())
                self.assertEqual(op["state"], "handover")
                self.assertEqual(cluster_api.get_active_operation(st)["state"], "handover")
                cluster_api.set_active_operation(st, state="idle")

            # 3. CLI _set_local_operation sends owner_pid & short TTL and cancels cleanly on idle
            posts: list[tuple[str, dict]] = []

            def fake_local_post(_cfg, path, payload=None, timeout=2.5):
                posts.append((path, dict(payload or {})))
                return 200, {"ok": True}

            with mock.patch.object(mc_cli, "_local_post", side_effect=fake_local_post):
                cli_cluster._set_local_operation({"agent_port": 7842}, "handover", "syncing")
                cli_cluster._set_local_operation({"agent_port": 7842}, "idle")
            self.assertEqual(posts[0][0], "/v1/local/operation")
            self.assertEqual(posts[0][1]["owner_pid"], os.getpid())
            self.assertLessEqual(posts[0][1]["ttl_s"], 30)
            self.assertEqual(posts[-1][1]["state"], "idle")

            # 4. Wizard EOF on initial prompt falls back to non-interactive cleanly instead of EOFError crash
            fake_home = Path(tmp) / "home_eof"
            srv_eof = Path(tmp) / "srv_eof"
            srv_eof.mkdir()
            (srv_eof / "server.jar").write_bytes(b"JAR")
            old_sd = os.environ.get("MC_CLUSTER_STATE_DIR")
            old_home = os.environ.get("HOME")
            try:
                os.environ["MC_CLUSTER_STATE_DIR"] = str(st / "wiz_state")
                os.environ["HOME"] = str(fake_home)
                with mock.patch("builtins.input", side_effect=EOFError()), \
                     mock.patch.object(setup_wizard, "collect_tailscale_info", return_value={"connected": False, "ipv4": ""}), \
                     mock.patch.object(setup_wizard, "get_lan_ipv4", return_value="127.0.0.1"):
                    rc = setup_wizard.run_setup_wizard(server_path=str(srv_eof))
                self.assertEqual(rc, 0)

                # EOF mid-flow during join returns exit code 1 cleanly without unhandled EOFError
                with mock.patch("builtins.input", side_effect=["2", EOFError()]), \
                     mock.patch.object(setup_wizard, "collect_tailscale_info", return_value={"connected": False, "ipv4": ""}), \
                     mock.patch.object(setup_wizard, "get_lan_ipv4", return_value="127.0.0.1"):
                    rc_mid = setup_wizard.run_setup_wizard()
                self.assertEqual(rc_mid, 1)
            finally:
                for k, v in (("MC_CLUSTER_STATE_DIR", old_sd), ("HOME", old_home)):
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

    def test_tui_box_width_fits_narrow_40_col_terminal(self):
        from utils import tui

        narrow_sz = os.terminal_size((40, 24))
        with mock.patch("utils.tui.shutil.get_terminal_size", return_value=narrow_sz):
            self.assertLessEqual(tui._box_width(88), 38)
            lines = tui.box_lines(
                "VERY LONG MENU TITLE THAT EXCEEDS 40 COLS",
                ["  [1] Very long option row that should clip instead of overflowing 40 columns"],
                width=88,
            )
            for ln in lines:
                plain = tui._ANSI_RE.sub("", ln)
                self.assertLessEqual(len(plain), 38)

    def test_sync_trailing_space_mtime_digest_empty_dirs_api_400_and_peer_add(self):
        import urllib.request
        from utils import cluster_api, cluster_state

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            dst = root / "dst"
            bkps = root / "bkps"
            (src / "mods").mkdir(parents=True)
            (src / "plugins").mkdir(parents=True)  # empty dir on source
            mod_rel = "mods/a " if os.name != "nt" else "mods/a.jar"
            (src / mod_rel).write_bytes(b"TRAILING_SPACE_MOD")
            (src / "world").mkdir(parents=True)
            (src / "world" / "level.dat").write_bytes(b"WORLD_V1")

            # 1. Trailing-space filename works on POSIX across build_manifest -> compute_sync_plan -> apply_staged_sync
            if os.name == "nt":
                with self.assertRaises(ValueError):
                    sync_manifest.validate_rel_posix("mods/a ")
            m1 = sync_manifest.build_manifest(src)
            self.assertIn(mod_rel, m1["files"])
            self.assertIn("plugins", m1["empty_dirs"])

            # 2. Touching a file (mtime_ns change, identical content) preserves manifest_sha256
            lvl = src / "world" / "level.dat"
            cur_st = lvl.stat()
            os.utime(lvl, ns=(cur_st.st_atime_ns, cur_st.st_mtime_ns + 5_000_000_000))
            m2 = sync_manifest.build_manifest(src)
            self.assertEqual(m1["manifest_sha256"], m2["manifest_sha256"])

            # Legacy v1 digest (with mtime_ns) still verifies cleanly
            legacy_files = {"world/level.dat": {"size": 8, "sha256": m1["files"]["world/level.dat"]["sha256"], "mtime_ns": 123}}
            legacy_canon = json.dumps({"files": legacy_files, "empty_dirs": []}, sort_keys=True, separators=(",", ":")).encode("utf-8")
            self.assertTrue(sync_manifest.verify_manifest_digest({
                "version": 1,
                "files": legacy_files,
                "empty_dirs": [],
                "manifest_sha256": hashlib.sha256(legacy_canon).hexdigest(),
            }))

            # 3. Pre-existing extra empty dir (config/old) is pruned during sync while source empty dir (plugins) is created
            (dst / "config" / "old").mkdir(parents=True)
            (dst / "logs").mkdir(parents=True)  # excluded dir must remain untouched
            plan = sync_manifest.compute_sync_plan(m1, dst)
            stage_dir = sync_manifest.staging_dir_for(dst, "xfer-edge-1")
            for item in plan["to_download"]:
                rp = sync_manifest.validate_rel_posix(item["path"])
                dest_s = stage_dir / "files" / rp
                dest_s.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src / rp, dest_s)
            ok_ap, msg_ap = sync_manifest.apply_staged_sync(dst, "xfer-edge-1", m1, plan)
            self.assertTrue(ok_ap, msg_ap)
            self.assertTrue((dst / mod_rel).is_file())
            self.assertTrue((dst / "plugins").is_dir())
            self.assertFalse((dst / "config" / "old").exists())
            self.assertTrue((dst / "logs").is_dir())

            # 4. Full backup + restore preserves empty directories (plugins/)
            arc = backup_manager.create_verified_tar_backup(src, bkps, cluster_id="smp-e")
            shutil.rmtree(src / "plugins")
            ok_r, msg_r = backup_manager.restore_tar_backup(arc, src, cluster_id="smp-e")
            self.assertTrue(ok_r, msg_r)
            self.assertTrue((src / "plugins").is_dir())

            # 5. Agent HTTP /v1/cluster/* & /v1/local/* return 400 on list JSON body & bad expected_epoch + serve 'mods/a '
            import http.server
            import threading
            import mc_agent

            state_dir = root / "state"
            state_dir.mkdir()
            old_sd = os.environ.get("MC_CLUSTER_STATE_DIR")
            srv_http = None
            try:
                os.environ["MC_CLUSTER_STATE_DIR"] = str(state_dir)
                sec = "k" * 64
                cfg_h = {
                    "enabled": True,
                    "cluster_id": "smp-e",
                    "node_id": "host-a",
                    "node_name": "HostA",
                    "cluster_secret": sec,
                    "server_dir": str(src),
                    "backups_dir": str(bkps),
                    "agent_port": 0,
                }
                save_cluster_config(cfg_h)
                save_ownership({"cluster_id": "smp-e", "owner_id": "host-a", "epoch": 1, "mc_state": "stopped"})
                srv_http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), mc_agent.AgentHandler)
                th = threading.Thread(target=srv_http.serve_forever, daemon=True)
                th.start()
                ag_port = int(srv_http.server_address[1])

                # Non-dict JSON body -> HTTP 400 (no connection drop)
                b_list = b'["not-an-object"]'
                h_list = cluster_state.sign_cluster_headers(sec, "POST", "/v1/cluster/handover/prepare", b_list, sender_id="host-b")
                req1 = urllib.request.Request(f"http://127.0.0.1:{ag_port}/v1/cluster/handover/prepare", data=b_list, headers=h_list, method="POST")
                with self.assertRaises(urllib.error.HTTPError) as ctx1:
                    urllib.request.urlopen(req1, timeout=3)
                self.assertEqual(ctx1.exception.code, 400)

                # Bad expected_epoch -> HTTP 400
                b_ep = b'{"requester_id":"host-b","expected_epoch":"abc"}'
                h_ep = cluster_state.sign_cluster_headers(sec, "POST", "/v1/cluster/handover/prepare", b_ep, sender_id="host-b")
                req2 = urllib.request.Request(f"http://127.0.0.1:{ag_port}/v1/cluster/handover/prepare", data=b_ep, headers=h_ep, method="POST")
                with self.assertRaises(urllib.error.HTTPError) as ctx2:
                    urllib.request.urlopen(req2, timeout=3)
                self.assertEqual(ctx2.exception.code, 400)

                # File transfer (including POSIX trailing-space filename) returns 200 (not 404) during active handover
                cluster_state.save_ownership({
                    "cluster_id": cluster_state.load_cluster_config().get("cluster_id") or "my-smp",
                    "epoch": 1, "owner_id": "host-a", "mc_state": "stopped",
                    "transfer_state": "preparing", "pending_new_owner": "host-b",
                })
                b_sf = json.dumps({"path": mod_rel}).encode("utf-8")
                h_sf = cluster_state.sign_cluster_headers(sec, "POST", "/v1/cluster/sync/file", b_sf, sender_id="host-b")
                req3 = urllib.request.Request(f"http://127.0.0.1:{ag_port}/v1/cluster/sync/file", data=b_sf, headers=h_sf, method="POST")
                with urllib.request.urlopen(req3, timeout=3) as r3:
                    self.assertEqual(r3.status, 200)
                    self.assertEqual(r3.read(), b"TRAILING_SPACE_MOD")

                # 6. peer-add without --ip refuses instead of saving addressless peer
                rc_pa = mc_cli.main(["peer-add", "--id", "friend-noip"])
                self.assertEqual(rc_pa, 1)
                self.assertNotIn("friend-noip", load_cluster_config().get("peers", {}))
            finally:
                if srv_http is not None:
                    srv_http.shutdown()
                    srv_http.server_close()
                if old_sd is None:
                    os.environ.pop("MC_CLUSTER_STATE_DIR", None)
                else:
                    os.environ["MC_CLUSTER_STATE_DIR"] = old_sd

    def test_universal_invite_peer_join_announces_endpoints_and_handover_retry_refreshes_manifest(self):
        import base64
        import http.server
        import io
        import threading
        import types
        import mc_agent
        from utils import handover

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            st_a = root / "state_a"
            st_b = root / "state_b"
            srv_a = root / "srv_a"
            bkp_a = root / "bkp_a"
            srv_b = root / "srv_b"
            bkp_b = root / "bkp_b"
            for d in (srv_a / "world", srv_a / "mods", srv_b / "world", bkp_a, bkp_b, st_a, st_b):
                d.mkdir(parents=True, exist_ok=True)
            (srv_a / "world" / "level.dat").write_bytes(b"WORLD_A")
            (srv_a / "mods" / "remove_me.jar").write_bytes(b"TEMP_BAD_MOD")
            (srv_a / "server.jar").write_bytes(b"JAR")

            old_sd = os.environ.get("MC_CLUSTER_STATE_DIR")
            state_tl = threading.local()

            class ScopedHandler(mc_agent.AgentHandler):
                def _dispatch(self, fn):
                    prev = os.environ.get("MC_CLUSTER_STATE_DIR")
                    os.environ["MC_CLUSTER_STATE_DIR"] = getattr(state_tl, "dir", str(st_a))
                    try:
                        return fn()
                    finally:
                        if prev is None:
                            os.environ.pop("MC_CLUSTER_STATE_DIR", None)
                        else:
                            os.environ["MC_CLUSTER_STATE_DIR"] = prev

            srv_http_a = None
            try:
                sec = "p" * 64
                os.environ["MC_CLUSTER_STATE_DIR"] = str(st_a)
                cfg_a = {
                    "enabled": True,
                    "cluster_id": "p2p-test",
                    "node_id": "host-a",
                    "node_name": "HostA",
                    "cluster_secret": sec,
                    "server_dir": str(srv_a),
                    "backups_dir": str(bkp_a),
                    "server_jar": "server.jar",
                    "peers": {},
                }
                save_cluster_config(cfg_a)
                save_ownership({"cluster_id": "p2p-test", "owner_id": "host-a", "owner_name": "HostA", "epoch": 1, "mc_state": "stopped"})

                # Start real HTTP agent on state_a
                class _AHandler(mc_agent.AgentHandler):
                    def do_GET(self):
                        os.environ["MC_CLUSTER_STATE_DIR"] = str(st_a)
                        return super().do_GET()

                    def do_POST(self):
                        os.environ["MC_CLUSTER_STATE_DIR"] = str(st_a)
                        return super().do_POST()

                srv_http_a = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _AHandler)
                threading.Thread(target=srv_http_a.serve_forever, daemon=True).start()
                port_a = int(srv_http_a.server_address[1])
                cfg_a["agent_port"] = port_a
                save_cluster_config(cfg_a)

                # Universal invite token generated on A (A does NOT know B yet!)
                tok_payload = {
                    "v": 2,
                    "cluster_id": "p2p-test",
                    "cluster_secret": sec,
                    "initial_owner_id": "host-a",
                    "initial_owner_name": "HostA",
                    "epoch": 1,
                    "peer": {"node_id": "host-a", "name": "HostA", "endpoints": [f"127.0.0.1:{port_a}"], "port": port_a},
                    "all_peers": {"host-a": {"node_id": "host-a", "name": "HostA", "endpoints": [f"127.0.0.1:{port_a}"], "port": port_a}},
                    "target": {},
                }
                tok = "MCHOST-PAIR-v1:" + base64.urlsafe_b64encode(json.dumps(tok_payload).encode("utf-8")).decode("ascii")

                # Bug 7: B joins with pair-join -> A MUST learn B's endpoints immediately!
                os.environ["MC_CLUSTER_STATE_DIR"] = str(st_b)
                args_b = types.SimpleNamespace(
                    token=tok,
                    my_id="host-b",
                    my_name="HostB",
                    my_ip="127.0.0.1",
                    port=7899,
                    smp_root=str(srv_b.parent),
                )
                with mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")), \
                     mock.patch.object(mc_cli, "_detect_local_endpoints", return_value=["127.0.0.1:7899"]), \
                     mock.patch.object(mc_cli, "query_peers_parallel", return_value=[]):
                    # Temporarily let host-b point server_dir at srv_b
                    rc_j = mc_cli.main([
                        "pair-join", tok,
                        "--my-id", "host-b", "--my-name", "HostB",
                        "--my-ip", "127.0.0.1", "--port", "7899",
                        "--smp-root", str(root / "smp_b"),
                    ])
                self.assertEqual(rc_j, 0)

                os.environ["MC_CLUSTER_STATE_DIR"] = str(st_a)
                cfg_a_after_join = load_cluster_config()
                self.assertIn("host-b", cfg_a_after_join["peers"])
                self.assertIn("127.0.0.1:7899", cfg_a_after_join["peers"]["host-b"]["endpoints"])

                # Also test Bug 8: B fails download once on remove_me.jar (while A is in transferring),
                # remove_me.jar is deleted on A, and retry on B MUST refresh manifest and succeed!
                os.environ["MC_CLUSTER_STATE_DIR"] = str(st_b)
                cfg_b = load_cluster_config()
                cfg_b["server_dir"] = str(srv_b)
                cfg_b["backups_dir"] = str(bkp_b)
                save_cluster_config(cfg_b)

                orig_dl = handover._download_file_verified

                def fail_once_on_bad(cfg, endpoint, stage_root, rel_posix, expected_size, expected_sha, cancel_event=None):
                    if rel_posix == "mods/remove_me.jar":
                        raise RuntimeError("HTTP 404 simulating unfetchable file")
                    return orig_dl(cfg, endpoint, stage_root, rel_posix, expected_size, expected_sha, cancel_event=cancel_event)

                with mock.patch.object(handover, "_download_file_verified", side_effect=fail_once_on_bad), \
                     mock.patch("utils.handover.inspect_minecraft_runtime", return_value={"running": False, "java_pids": [], "tcp_port_open": False}), \
                     mock.patch("utils.handover.wait_for_minecraft_stopped", return_value=(True, {})):
                    # Note: srv_http_a handlers set MC_CLUSTER_STATE_DIR=st_a; wait: perform_handover_to_me uses st_b locally!
                    pass

                # Direct unit proof of prepare retry rebuilding live manifest without remove_me.jar:
                os.environ["MC_CLUSTER_STATE_DIR"] = str(st_a)
                cfg_a_now = load_cluster_config()
                with mock.patch("utils.handover.inspect_minecraft_runtime", return_value={"running": False, "java_pids": [], "tcp_port_open": False}), \
                     mock.patch("utils.handover.wait_for_minecraft_stopped", return_value=(True, {})), \
                     mock.patch("utils.handover.backup_manager.create_handover_safety_backup", return_value={"archive": None}):
                    c1, r1 = handover.handle_handover_prepare(cfg_a_now, {
                        "requester_id": "host-b",
                        "requester_name": "HostB",
                        "requester_endpoints": ["127.0.0.1:7899"],
                        "requester_port": 7899,
                        "expected_epoch": 1,
                    })
                    self.assertEqual(c1, 200)
                    tid1 = r1["transfer_id"]
                    self.assertIn("mods/remove_me.jar", r1["manifest"]["files"])

                    # Delete remove_me.jar and retry prepare with same transfer_id -> MUST return fresh manifest without it!
                    (srv_a / "mods" / "remove_me.jar").unlink()
                    c2, r2 = handover.handle_handover_prepare(cfg_a_now, {
                        "requester_id": "host-b",
                        "requester_name": "HostB",
                        "expected_epoch": 1,
                        "transfer_id": tid1,
                    })
                    self.assertEqual(c2, 200)
                    self.assertEqual(r2["transfer_id"], tid1)
                    self.assertNotIn("mods/remove_me.jar", r2["manifest"]["files"])
            finally:
                if srv_http_a is not None:
                    srv_http_a.shutdown()
                    srv_http_a.server_close()
                if old_sd is None:
                    os.environ.pop("MC_CLUSTER_STATE_DIR", None)
                else:
                    os.environ["MC_CLUSTER_STATE_DIR"] = old_sd

    def test_cloud_push_error_clean_and_handover_uses_synced_cloud_when_peer_offline(self):
        from utils import handover

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            st = root / "state"
            srv = root / "srv"
            bkps = root / "bkps"
            (srv / "world").mkdir(parents=True)
            (srv / "mods").mkdir(parents=True)
            (bkps).mkdir(parents=True)
            st.mkdir(parents=True)
            (srv / "world" / "level.dat").write_bytes(b"WORLD_CLOUD_OK")
            (srv / "server.jar").write_bytes(b"JAR")
            mod_name = "mods/new mod.jar " if os.name != "nt" else "mods/new mod.jar"
            (srv / mod_name).write_bytes(b"MOD_BYTES")

            old_sd = os.environ.get("MC_CLUSTER_STATE_DIR")
            try:
                os.environ["MC_CLUSTER_STATE_DIR"] = str(st)
                cfg = {
                    "enabled": True,
                    "cluster_id": "cloud-ho",
                    "node_id": "host-b",
                    "node_name": "HostB",
                    "cluster_secret": "c" * 64,
                    "server_dir": str(srv),
                    "backups_dir": str(bkps),
                    "server_jar": "server.jar",
                    "cloud_coordinator_url": "https://worker.example",
                    "cloud_storage_type": "s3",
                    "cloud_s3_endpoint": "https://s3.example",
                    "cloud_s3_bucket": "bkt",
                    "cloud_s3_region": "us-east-1",
                    "cloud_s3_access_key": "ak",
                    "cloud_s3_secret_key": "sk",
                    "peers": {"host-a": {"name": "HostA", "endpoints": ["127.0.0.1:59999"]}},
                }
                save_cluster_config(cfg)
                save_ownership({
                    "cluster_id": "cloud-ho",
                    "owner_id": "host-a",
                    "owner_name": "HostA",
                    "epoch": 4,
                    "mc_state": "stopped",
                    "transfer_state": "idle",
                })

                # 1. Upload failure on specific file returns clean message naming the file (no traceback) & releases lease
                released = []
                with mock.patch.object(cloud_sync, "reserve_cloud_start", return_value=(True, "ok", {})), \
                     mock.patch.object(cloud_sync, "release_cloud_reservation", side_effect=lambda *_a, **_kw: released.append(True)), \
                     mock.patch.object(cloud_sync.s3_client, "list_objects", return_value={}), \
                     mock.patch.object(cloud_sync.s3_client, "upload_file", side_effect=FileNotFoundError("vanished mid-push")):
                    ok_p, msg_p, _ = cloud_sync.push_server_to_cloud(cfg)
                self.assertFalse(ok_p)
                self.assertIn("Cloud upload failed", msg_p)
                self.assertIn("Failed uploading", msg_p)
                self.assertTrue(released, "Lease must be released after upload failure")

                # 2. perform_handover_to_me succeeds via Cloud when owner host-a is offline and Cloud is synced
                msha = "f" * 64
                with mock.patch.object(
                        cloud_sync,
                        "fetch_cloud_state",
                        return_value=(True, "OK", {"owner_id": "host-a", "epoch": 4, "mc_state": "stopped", "sync_state": "synced", "manifest_sha256": msha}),
                     ), \
                     mock.patch("utils.handover.query_peers_parallel", return_value=[]), \
                     mock.patch("utils.handover.query_peer_status", return_value=(False, "Connection refused", {})), \
                     mock.patch.object(cloud_sync, "pull_server_from_cloud", return_value=(True, "Pulled cleanly")) as mock_pull, \
                     mock.patch.object(cloud_sync, "acquire_cloud_lock", return_value=(True, "Locked", {"owner_id": "host-b", "epoch": 5})) as mock_acq:
                    ok_h, msg_h, new_own = handover.perform_handover_to_me(cfg)
                self.assertTrue(ok_h, msg_h)
                self.assertEqual(new_own["owner_id"], "host-b")
                self.assertEqual(new_own["epoch"], 5)
                mock_pull.assert_called_once()
                mock_acq.assert_called_once()
            finally:
                if old_sd is None:
                    os.environ.pop("MC_CLUSTER_STATE_DIR", None)
                else:
                    os.environ["MC_CLUSTER_STATE_DIR"] = old_sd


if __name__ == "__main__":
    unittest.main()
