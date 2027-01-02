from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sys
import tarfile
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
    for k in ("MC_SERVER_PROFILE", "MC_AGENT_PINNED_PROFILE", "MC_SKIP_ENSURE_AGENT"):
        os.environ.pop(k, None)
    return orig


def _make_handler(method: str, path: str, body: bytes = b"", client_ip: str = "127.0.0.1", headers: dict | None = None):
    import mc_agent

    h = object.__new__(mc_agent.AgentHandler)
    h.client_address = (client_ip, 55555)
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


class ClusterApiAndSecurityAdversarialTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pmw_adv_api_"))
        self.orig_env = _set_isolated_env(self.tmp)
        self.srv = self.tmp / "srv"
        self.srv.mkdir(parents=True)
        (self.srv / "server.properties").write_text("server-port=25565\n", encoding="utf-8")

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.orig_env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _setup_cfg(self):
        from utils.cluster_state import load_cluster_config, load_ownership, save_cluster_config, save_ownership

        cfg = load_cluster_config()
        cfg.update({
            "enabled": True,
            "cluster_id": "sec-smp",
            "cluster_secret": "s" * 48,
            "node_id": "host-a",
            "node_name": "HostA",
            "server_dir": str(self.srv),
            "backups_dir": str(self.tmp / "backups"),
            "peers": {"host-b": {"name": "HostB", "endpoints": ["10.0.0.2:7842"], "port": 7842}},
        })
        save_cluster_config(cfg)
        own = load_ownership(cfg)
        own["owner_id"] = "host-a"
        own["owner_name"] = "HostA"
        own["epoch"] = 1
        save_ownership(own)
        return cfg

    def test_security_auth_replay_payload_csrf_and_path_traversal(self):
        from utils.cluster_api import handle_cluster_post
        from utils.cluster_state import LOCAL_TOKEN_HEADER, get_or_create_local_token, sign_cluster_headers

        cfg = self._setup_cfg()
        tok = get_or_create_local_token()
        mc_srv = mock.MagicMock()
        mc_srv.is_running.return_value = False

        # 1. Cross-origin CSRF blocked on /v1/local/* even with valid token & loopback IP
        h_csrf = _make_handler("POST", "/v1/local/start", b"{}", headers={"Host": "127.0.0.1:7842", "Origin": "https://evil.site", LOCAL_TOKEN_HEADER: tok})
        handle_cluster_post(h_csrf, "/v1/local/start", mc_srv)
        self.assertEqual(h_csrf._status, 403)

        # 2. Oversized Content-Length (413) & negative Content-Length (400) & non-dict JSON (400)
        h_big = _make_handler("POST", "/v1/local/start", b"{}", headers={"Host": "127.0.0.1:7842", LOCAL_TOKEN_HEADER: tok, "Content-Length": str(50 * 1024 * 1024)})
        handle_cluster_post(h_big, "/v1/local/start", mc_srv)
        self.assertEqual(h_big._status, 413)

        h_neg = _make_handler("POST", "/v1/local/start", b"{}", headers={"Host": "127.0.0.1:7842", LOCAL_TOKEN_HEADER: tok, "Content-Length": "-5"})
        handle_cluster_post(h_neg, "/v1/local/start", mc_srv)
        self.assertEqual(h_neg._status, 400)

        h_list = _make_handler("POST", "/v1/local/start", b"[1,2]", headers={"Host": "127.0.0.1:7842", LOCAL_TOKEN_HEADER: tok})
        handle_cluster_post(h_list, "/v1/local/start", mc_srv)
        self.assertEqual(h_list._status, 400)

        # 3. Signed peer HMAC: valid vs tampered body vs expired timestamp
        body_ok = json.dumps({"path": "world/level.dat"}).encode("utf-8")
        hdrs_ok = sign_cluster_headers(cfg["cluster_secret"], "POST", "/v1/cluster/sync/file", body_ok, sender_id="host-b")
        h_tamper = _make_handler("POST", "/v1/cluster/sync/file", json.dumps({"path": "../secret"}).encode("utf-8"), headers=hdrs_ok)
        handle_cluster_post(h_tamper, "/v1/cluster/sync/file", mc_srv)
        self.assertEqual(h_tamper._status, 401)

        with mock.patch("utils.cluster_state.time.time", return_value=time.time() - 3600):
            hdrs_old = sign_cluster_headers(cfg["cluster_secret"], "POST", "/v1/cluster/sync/file", body_ok, sender_id="host-b")
        h_replay = _make_handler("POST", "/v1/cluster/sync/file", body_ok, headers=hdrs_old)
        handle_cluster_post(h_replay, "/v1/cluster/sync/file", mc_srv)
        self.assertEqual(h_replay._status, 401)

        # 4. Path traversal & symlink escape blocked by /v1/cluster/sync/file, valid file streams cleanly
        (self.srv / "plugins").mkdir(exist_ok=True)
        secret_outside = self.tmp / "host_secret.txt"
        secret_outside.write_text("TOPSECRET", encoding="utf-8")
        try:
            os.symlink(secret_outside, self.srv / "plugins" / "leak.txt")
        except OSError:
            pass

        from utils.cluster_state import save_ownership
        save_ownership({"cluster_id": cfg["cluster_id"], "epoch": 1, "owner_id": cfg["node_id"], "mc_state": "stopped", "transfer_state": "preparing", "pending_new_owner": "host-b"})
        for bad_rel, exp_code in [("../secret", 400), ("plugins/leak.txt", 404)]:
            b = json.dumps({"path": bad_rel}).encode("utf-8")
            hdrs = sign_cluster_headers(cfg["cluster_secret"], "POST", "/v1/cluster/sync/file", b, sender_id="host-b")
            h_bad = _make_handler("POST", "/v1/cluster/sync/file", b, headers=hdrs)
            with mock.patch("utils.cluster_api.inspect_minecraft_runtime", return_value={"running": False}):
                handle_cluster_post(h_bad, "/v1/cluster/sync/file", mc_srv)
            self.assertEqual(h_bad._status, exp_code)

        (self.srv / "world").mkdir(exist_ok=True)
        (self.srv / "world" / "level.dat").write_bytes(b"MCWORLD")
        hdrs_good = sign_cluster_headers(cfg["cluster_secret"], "POST", "/v1/cluster/sync/file", body_ok, sender_id="host-b")
        h_good = _make_handler("POST", "/v1/cluster/sync/file", body_ok, headers=hdrs_good)
        with mock.patch("utils.cluster_api.inspect_minecraft_runtime", return_value={"running": False}):
            handle_cluster_post(h_good, "/v1/cluster/sync/file", mc_srv)
        self.assertEqual(h_good._status, 200)
        self.assertEqual(h_good.wfile.getvalue(), b"MCWORLD")

    def test_cluster_peer_join_leave_rotate_and_local_start_guards(self):
        from utils.cluster_api import handle_cluster_post
        from utils.cluster_state import LOCAL_TOKEN_HEADER, get_or_create_local_token, load_cluster_config, load_ownership, save_ownership, sign_cluster_headers

        cfg = self._setup_cfg()
        tok = get_or_create_local_token()
        mc_srv = mock.MagicMock()
        mc_srv.is_running.return_value = False

        # peer-join out-of-range port rejected (400)
        b_badp = json.dumps({"node_id": "host-c", "name": "HostC", "endpoints": ["10.0.0.3:7842"], "port": 99999}).encode("utf-8")
        h_badp = _make_handler("POST", "/v1/cluster/peer-join", b_badp, headers=sign_cluster_headers(cfg["cluster_secret"], "POST", "/v1/cluster/peer-join", b_badp, sender_id="host-c"))
        handle_cluster_post(h_badp, "/v1/cluster/peer-join", mc_srv)
        self.assertEqual(h_badp._status, 400)

        # valid peer-join + valid peer-leave + rotate-secret revoking peer
        b_okp = json.dumps({"node_id": "host-c", "name": "HostC", "endpoints": ["10.0.0.3:7842"], "port": 7842}).encode("utf-8")
        h_okp = _make_handler("POST", "/v1/cluster/peer-join", b_okp, headers=sign_cluster_headers(cfg["cluster_secret"], "POST", "/v1/cluster/peer-join", b_okp, sender_id="host-c"))
        handle_cluster_post(h_okp, "/v1/cluster/peer-join", mc_srv)
        self.assertEqual(h_okp._status, 200)
        self.assertIn("host-c", load_cluster_config()["peers"])

        b_lv = json.dumps({"node_id": "host-c"}).encode("utf-8")
        h_lv = _make_handler("POST", "/v1/cluster/peer-leave", b_lv, headers=sign_cluster_headers(cfg["cluster_secret"], "POST", "/v1/cluster/peer-leave", b_lv, sender_id="host-c"))
        handle_cluster_post(h_lv, "/v1/cluster/peer-leave", mc_srv)
        self.assertEqual(h_lv._status, 200)
        self.assertNotIn("host-c", load_cluster_config()["peers"])

        new_sec = "z" * 48
        b_rot = json.dumps({"new_secret": new_sec, "revoked_node_id": "host-b"}).encode("utf-8")
        h_rot = _make_handler("POST", "/v1/cluster/rotate-secret", b_rot, headers=sign_cluster_headers(cfg["cluster_secret"], "POST", "/v1/cluster/rotate-secret", b_rot, sender_id="host-b"))
        handle_cluster_post(h_rot, "/v1/cluster/rotate-secret", mc_srv)
        self.assertEqual(h_rot._status, 200)
        self.assertEqual(load_cluster_config()["cluster_secret"], new_sec)
        self.assertIn("host-b", load_cluster_config()["revoked_peers"])

        # /v1/local/start refused when not owner (409) & when unmanaged Java active (409)
        own = load_ownership(cfg)
        own["owner_id"] = "other-host"
        save_ownership(own)
        h_not_own = _make_handler("POST", "/v1/local/start", b"{}", headers={"Host": "127.0.0.1:7842", LOCAL_TOKEN_HEADER: tok})
        handle_cluster_post(h_not_own, "/v1/local/start", mc_srv)
        self.assertEqual(h_not_own._status, 409)

        own["owner_id"] = "host-a"
        save_ownership(own)
        with mock.patch("utils.cluster_api.inspect_minecraft_runtime", return_value={"running": True}):
            h_ext = _make_handler("POST", "/v1/local/start", b"{}", headers={"Host": "127.0.0.1:7842", LOCAL_TOKEN_HEADER: tok})
            handle_cluster_post(h_ext, "/v1/local/start", mc_srv)
            self.assertEqual(h_ext._status, 409)


class CloudSyncAndHandoverAdversarialTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pmw_adv_cld_"))
        self.orig_env = _set_isolated_env(self.tmp)
        self.srv = self.tmp / "srv"
        self.srv.mkdir(parents=True)
        (self.srv / "server.properties").write_text("server-port=25565\n", encoding="utf-8")

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.orig_env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_azure_chunked_upload_retry_blocklist_and_lease_heartbeat(self):
        from utils import cloud_sync

        cfg = {
            "node_id": "n1",
            "cluster_id": "c1",
            "cluster_secret": "s" * 40,
            "cloud_coordinator_url": "https://worker.example",
            "cloud_blob_sas_url": "https://acct.blob.core.windows.net/cont?sv=2023&sig=xyz",
        }
        fp = self.tmp / "region.mca"
        fp.write_bytes(b"B" * 100)

        fake_sess = mock.MagicMock()
        # 2 blocks + 1 blocklist: force transient OSError + 503 on block 0, 503 on blocklist -> succeeds
        fake_sess.put.side_effect = [
            OSError("reset"),
            mock.MagicMock(status_code=503, text="busy"),
            mock.MagicMock(status_code=201, text=""),
            mock.MagicMock(status_code=201, text=""),
            mock.MagicMock(status_code=503, text="busy"),
            mock.MagicMock(status_code=201, text=""),
        ]
        with mock.patch("utils.cloud_sync._http_session", return_value=fake_sess), \
             mock.patch.object(cloud_sync, "BLOCK_THRESHOLD_BYTES", 10), \
             mock.patch.object(cloud_sync, "BLOCK_CHUNK_BYTES", 60), \
             mock.patch("utils.cloud_sync.time.sleep", lambda _s: None):
            cloud_sync._upload_blob_file(cfg["cloud_blob_sas_url"], "objects/hash1", fp, 100)
        self.assertEqual(fake_sess.put.call_count, 6)
        self.assertIn(b"<BlockList><Latest>", fake_sess.put.call_args_list[-1][1]["data"])

        # Lease heartbeat thread: retries transient 503, recovers, then stops cleanly on 409 conflict
        hb = cloud_sync._CloudLeaseHeartbeat(cfg, phase="pushing", detail="test", renew_interval_s=0.01)
        seq = [
            (True, 200, "ok", {}),
            (False, 503, "retry me", {}),
            (True, 200, "renewed", {}),
            (False, 409, "conflict", {}),
        ]
        seq_iter = iter(seq)

        def _fake_rsv(*_a, **_kw):
            ok_r, code_r, msg_r, st_r = next(seq_iter)
            cloud_sync._LEASE_THREAD_STATE.last_reserve_code = code_r
            return ok_r, msg_r, st_r

        with mock.patch("utils.cloud_sync.reserve_cloud_start", side_effect=_fake_rsv), \
             mock.patch("utils.cloud_sync.release_cloud_reservation"):
            ok_acq, _, _ = hb.acquire()
            self.assertTrue(ok_acq)
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and not hb.lost_error:
                time.sleep(0.01)
            self.assertIn("conflict", hb.lost_error)
            hb.close()

    def test_handover_commit_validation_cas_conflict_and_concurrent_replay(self):
        from utils.cluster_state import cas_update_coordinator_state, fetch_coordinator_state, load_cluster_config, load_ownership, peer_endpoints, save_cluster_config, save_ownership
        from utils.handover import handle_handover_abort, handle_handover_commit, handle_handover_prepare

        cfg = load_cluster_config()
        cfg.update({
            "enabled": True,
            "cluster_id": "ho-smp",
            "cluster_secret": "k" * 40,
            "node_id": "host-a",
            "node_name": "HostA",
            "server_dir": str(self.srv),
            "backups_dir": str(self.tmp / "backups"),
            "coordinator_url": "https://coord.example",
            "peers": {"host-b": {"name": "HostB", "tailscale_ip": "fd7a:115c:a1e0::2", "port": 7842}},
        })
        save_cluster_config(cfg)
        self.assertEqual(peer_endpoints(cfg, "host-b"), ["[fd7a:115c:a1e0::2]:7842"])

        own = load_ownership(cfg)
        own["owner_id"] = "host-a"
        own["epoch"] = 1
        save_ownership(own)
        (self.srv / "world").mkdir(exist_ok=True)
        (self.srv / "world" / "level.dat").write_bytes(b"DATA")

        # Prepare handover to host-b
        with mock.patch("utils.handover._stop_local_minecraft_for_handover", return_value=(True, "stopped")):
            c_prep, r_prep = handle_handover_prepare(cfg, {"requester_id": "host-b", "requester_name": "HostB", "expected_epoch": 1})
        self.assertEqual(c_prep, 200, r_prep)
        tid = r_prep["transfer_id"]
        sha = r_prep["manifest"]["manifest_sha256"]

        # Reject empty transfer_id / new_owner_id (400)
        c_empty, _ = handle_handover_commit(cfg, {"new_owner_id": "", "transfer_id": "", "expected_epoch": 1})
        self.assertEqual(c_empty, 400)

        # Simulate external Firebase CAS conflict (412) -> commit must fail 409 without advancing local epoch
        with mock.patch("requests.get", return_value=mock.MagicMock(status_code=200, headers={"ETag": '"e1"'}, json=lambda: {"epoch": 1})), \
             mock.patch("requests.put", return_value=mock.MagicMock(status_code=412)):
            c_cas, r_cas = handle_handover_commit(cfg, {"new_owner_id": "host-b", "new_owner_name": "HostB", "transfer_id": tid, "expected_epoch": 1, "manifest_sha256": sha})
        self.assertEqual(c_cas, 409)
        self.assertEqual(load_ownership(cfg)["epoch"], 1)

        # Direct CAS helpers check
        with mock.patch("requests.get", return_value=mock.MagicMock(status_code=200, headers={"ETag": '"e1"'}, json=lambda: {"epoch": 1})):
            self.assertTrue(fetch_coordinator_state(cfg)[0])
        with mock.patch("requests.put", return_value=mock.MagicMock(status_code=412)):
            self.assertFalse(cas_update_coordinator_state(cfg, {"epoch": 2}, '"e1"')[0])

        # Concurrent commits settle cleanly: epoch advances 1 -> 2, replays succeed idempotently
        results: list[int] = []
        with mock.patch("requests.get", return_value=mock.MagicMock(status_code=200, headers={"ETag": '"e1"'}, json=lambda: {"epoch": 1})), \
             mock.patch("requests.put", return_value=mock.MagicMock(status_code=204)):
            def _do_commit():
                c, _ = handle_handover_commit(cfg, {"new_owner_id": "host-b", "new_owner_name": "HostB", "transfer_id": tid, "expected_epoch": 1, "manifest_sha256": sha})
                results.append(c)

            t1 = threading.Thread(target=_do_commit)
            t2 = threading.Thread(target=_do_commit)
            t1.start()
            t2.start()
            t1.join(timeout=5)
            t2.join(timeout=5)
        self.assertEqual(results, [200, 200])
        self.assertEqual(load_ownership(cfg)["epoch"], 2)

        # Abort when no longer owner returns 200 idempotently without clobbering new owner
        c_ab, _ = handle_handover_abort(cfg, {"transfer_id": tid})
        self.assertEqual(c_ab, 200)
        self.assertEqual(load_ownership(cfg)["owner_id"], "host-b")

    def test_handover_manifest_response_hmac_prevents_mitm_tampering_and_downgrade(self):
        from utils.cluster_state import load_cluster_config, load_ownership, save_cluster_config, save_ownership
        from utils.handover import handle_handover_prepare, perform_handover_to_me, sign_handover_manifest_response
        from utils.sync_manifest import build_manifest

        cfg_a = load_cluster_config()
        cfg_a.update({
            "enabled": True,
            "cluster_id": "mitm-smp",
            "cluster_secret": "m" * 48,
            "node_id": "host-a",
            "node_name": "HostA",
            "server_dir": str(self.srv),
            "backups_dir": str(self.tmp / "backups"),
            "peers": {"host-b": {"name": "HostB", "endpoints": ["10.0.0.2:7842"]}},
        })
        save_cluster_config(cfg_a)
        own_a = load_ownership(cfg_a)
        own_a["owner_id"] = "host-a"
        own_a["epoch"] = 1
        save_ownership(own_a)
        (self.srv / "world").mkdir(exist_ok=True)
        (self.srv / "world" / "level.dat").write_bytes(b"LEGIT")

        # 1. Server prepare binds manifest_hmac to requester's nonce
        with mock.patch("utils.handover._stop_local_minecraft_for_handover", return_value=(True, "stopped")):
            c_p, r_p = handle_handover_prepare(cfg_a, {"requester_id": "host-b", "requester_name": "HostB", "expected_epoch": 1, "nonce": "nonce-123"})
        self.assertEqual(c_p, 200)
        self.assertEqual(
            r_p["manifest_hmac"],
            sign_handover_manifest_response(cfg_a["cluster_secret"], "nonce-123", r_p["transfer_id"], 1, r_p["manifest"]["manifest_sha256"]),
        )

        # 2. Client rejects stripped manifest_hmac (downgrade) & wrong-nonce replay / tampered manifest
        cfg_b = dict(cfg_a)
        cfg_b["node_id"] = "host-b"
        cfg_b["node_name"] = "HostB"
        cfg_b["peers"] = {"host-a": {"name": "HostA", "endpoints": ["10.0.0.1:7842"]}}
        evil_manifest = build_manifest(self.srv)

        for mode in ("stripped", "wrong_nonce"):
            aborted = []
            def _fake_post(_c, _ep, path, payload, timeout=30.0):
                if path == "/v1/cluster/handover/prepare":
                    resp = {"ok": True, "transfer_id": "tid-x", "epoch": 1, "manifest": evil_manifest}
                    if mode == "wrong_nonce":
                        resp["manifest_hmac"] = sign_handover_manifest_response(
                            cfg_b["cluster_secret"], "stale-other-nonce", "tid-x", 1, evil_manifest["manifest_sha256"]
                        )
                    return 200, resp
                if path == "/v1/cluster/handover/abort":
                    aborted.append(payload)
                    return 200, {"ok": True}
                return 200, {"ok": True}

            with mock.patch("utils.handover.inspect_minecraft_runtime", return_value={"running": False}), \
                 mock.patch("utils.handover.query_peer_status", return_value=(True, "OK", {"_endpoint": "10.0.0.1:7842", "ownership": {"owner_id": "host-a", "epoch": 1, "transfer_state": "idle"}})), \
                 mock.patch("utils.handover._signed_post", side_effect=_fake_post):
                ok_h, msg_h, _ = perform_handover_to_me(cfg_b, expected_owner_id="host-a")
            self.assertFalse(ok_h)
            self.assertIn("HMAC", msg_h)
            self.assertTrue(aborted)


class BackupSecurityAndManifestPerfTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pmw_adv_bk_"))
        self.srv = self.tmp / "srv"
        self.bk = self.tmp / "backups"
        self.srv.mkdir(parents=True)
        self.bk.mkdir(parents=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_untrusted_tar_path_traversal_and_symlink_rejected_on_restore(self):
        from utils import backup_manager

        (self.srv / "world").mkdir()
        (self.srv / "world" / "level.dat").write_bytes(b"SAFE")

        evil_tar = self.bk / "minecraft-server-evil.tar.gz"
        with tarfile.open(evil_tar, "w:gz") as tf:
            info = tarfile.TarInfo("../../pwned.txt")
            data = b"pwn"
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        sha_file = Path(str(evil_tar) + ".sha256")
        sha_file.write_text(f"{hashlib.sha256(evil_tar.read_bytes()).hexdigest()}  {evil_tar.name}\n", encoding="utf-8")

        listed = backup_manager.list_backups(self.bk)
        self.assertTrue(any(row.get("name") == evil_tar.name for row in listed))
        res_bad = backup_manager.restore_backup(evil_tar, self.srv)
        self.assertFalse(res_bad)
        self.assertFalse((self.tmp / "pwned.txt").exists())

    def test_manifest_stat_cache_benchmark_500_files(self):
        from utils.sync_manifest import build_manifest, load_manifest_cache, save_manifest_cache

        world_dir = self.srv / "world" / "region"
        world_dir.mkdir(parents=True)
        for i in range(500):
            (world_dir / f"r.{i % 25}.{i // 25}.mca").write_bytes(b"X" * 512)

        cache_fp = self.tmp / "stat_cache.json"
        m1 = build_manifest(self.srv)
        self.assertEqual(len(m1["files"]), 500)
        save_manifest_cache(cache_fp, m1)
        cached = load_manifest_cache(cache_fp)

        t0 = time.monotonic()
        with mock.patch("utils.sync_manifest.sha256_file", side_effect=AssertionError("Stat cache miss on unchanged 500 files")):
            m2 = build_manifest(self.srv, cached_manifest=cached)
        elapsed = time.monotonic() - t0
        self.assertEqual(m2["manifest_sha256"], m1["manifest_sha256"])
        self.assertLess(elapsed, 1.5)


if __name__ == "__main__":
    unittest.main()
