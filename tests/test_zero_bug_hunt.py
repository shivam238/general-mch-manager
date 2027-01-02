"""Permanent regression tests for Zero-Bug Hunt fixes (ZBH-001 through ZBH-035)."""
from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import subprocess
import tarfile
import types
from pathlib import Path
from unittest import mock

import pytest

import mc_cli
from utils import backup_manager, cli_cluster, ed25519, handover, process_guard, s3_client, sync_manifest


def test_zbh_001_handover_prepare_marks_cloud_stopped_when_running(tmp_path: Path, monkeypatch):
    srv = tmp_path / "srv"
    (srv / "world").mkdir(parents=True)
    (srv / "world" / "level.dat").write_bytes(b"LVL")
    (srv / "server.jar").write_bytes(b"JAR")
    bkp = tmp_path / "backups"
    bkp.mkdir()
    prof = tmp_path / "prof"
    prof.mkdir()
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(prof))
    monkeypatch.delenv("MC_SERVER_PROFILE", raising=False)
    monkeypatch.delenv("MC_BASE_STATE_DIR", raising=False)

    cfg = {
        "enabled": True,
        "cluster_id": "c1",
        "node_id": "host-a",
        "node_name": "Host A",
        "cluster_secret": "s" * 32,
        "cloud_coordinator_url": "https://coord.example",
        "cloud_auth_mode": "presign",
        "server_dir": str(srv),
        "backups_dir": str(bkp),
        "server_jar": "server.jar",
        "tmux_session": "",
        "mc_port": 25565,
    }
    from utils import cluster_state, cloud_sync
    cluster_state.save_cluster_config(cfg)
    cluster_state.save_ownership({
        "cluster_id": "c1",
        "epoch": 2,
        "owner_id": "host-a",
        "owner_name": "Host A",
        "mc_state": "running",
        "transfer_state": "idle",
    })
    stopped_calls = []
    monkeypatch.setattr(handover, "_stop_local_minecraft_for_handover", lambda *_a, **_kw: (True, "stopped"))
    monkeypatch.setattr(cloud_sync, "cloud_configured", lambda _c: True)
    monkeypatch.setattr(cloud_sync, "fetch_cloud_state", lambda _c: (True, "OK", {"owner_id": "host-a", "mc_state": "running", "epoch": 2}))
    monkeypatch.setattr(cloud_sync, "mark_cloud_stopped", lambda _c: (stopped_calls.append(True) or (True, "OK", {"owner_id": "host-a", "mc_state": "stopped", "epoch": 2})))
    monkeypatch.setattr(backup_manager, "create_handover_safety_backup", lambda *_a, **_kw: {"archive": None, "base_archive": ""})

    code, resp = handover.handle_handover_prepare(cfg, {"requester_id": "host-b", "requester_name": "Host B", "expected_epoch": 2})
    assert code == 200, resp
    assert len(stopped_calls) == 1


def test_zbh_002_swap_staged_server_dir_preserves_rollback_on_reclaim_collision(tmp_path: Path):
    srv = tmp_path / "srv"
    srv.mkdir()
    (srv / "backups").mkdir()
    (srv / "backups" / "important.tar.gz").write_bytes(b"KEEP_ME")
    (srv / "world").mkdir()
    (srv / "world" / "level.dat").write_bytes(b"OLD")

    stage = tmp_path / "stage"
    stage.mkdir()
    # Archive maliciously/accidentally contains a conflicting top-level backups/ folder
    (stage / "backups").mkdir()
    (stage / "world").mkdir()
    (stage / "world" / "level.dat").write_bytes(b"NEW")

    rollback = tmp_path / "rollback"
    with pytest.raises(RuntimeError, match="reclaiming local files was incomplete"):
        backup_manager._swap_staged_server_dir(stage, srv, rollback)
    assert (rollback / "backups" / "important.tar.gz").read_bytes() == b"KEEP_ME"


def test_zbh_003_rollback_sync_paths_handles_file_replaced_by_nested_dir(tmp_path: Path):
    root = tmp_path / "srv"
    rb = tmp_path / "rb"
    (root / "world" / "data" / "sub").mkdir(parents=True)
    nested_file = root / "world" / "data" / "sub" / "file.txt"
    nested_file.write_bytes(b"REMOTE")
    rb_file = rb / "world" / "data"
    rb_file.parent.mkdir(parents=True)
    rb_file.write_bytes(b"ORIGINAL_FILE")

    errs = sync_manifest._rollback_sync_paths(
        root,
        rb,
        restore_rel_paths=[Path("world/data")],
        remove_rel_paths=[Path("world/data/sub/file.txt")],
    )
    assert errs == []
    assert (root / "world" / "data").is_file()
    assert (root / "world" / "data").read_bytes() == b"ORIGINAL_FILE"


def test_zbh_004_006_recover_preserves_fresh_p2p_world_and_blocks_running_cloud_owner(tmp_path: Path, monkeypatch):
    from utils import cloud_sync, cluster_state
    prof = tmp_path / "prof"
    prof.mkdir()
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(prof))
    monkeypatch.delenv("MC_SERVER_PROFILE", raising=False)
    monkeypatch.delenv("MC_BASE_STATE_DIR", raising=False)
    cfg = {
        "enabled": True,
        "cluster_id": "c1",
        "node_id": "host-b",
        "node_name": "Host B",
        "cluster_secret": "s" * 32,
        "cloud_coordinator_url": "https://coord.example",
        "cloud_auth_mode": "presign",
        "server_dir": str(tmp_path / "srv"),
        "backups_dir": str(tmp_path / "backups"),
        "peers": {"host-a": {"endpoints": ["100.0.0.1:7842"]}},
    }
    cluster_state.save_cluster_config(cfg)

    # ZBH-006: non-stale pending_handover_commit must NOT pull older Cloud snapshot
    pulled = []
    own = {
        "owner_id": "host-a",
        "epoch": 5,
        "last_manifest_sha256": "0" * 64,
        "pending_handover_commit": {"manifest_sha256": "2" * 64, "expected_cloud_epoch": 5},
    }
    monkeypatch.setattr(cloud_sync, "fetch_cloud_state", lambda _c: (True, "OK", {"owner_id": "host-b", "mc_state": "stopped", "sync_state": "synced", "epoch": 5, "manifest_sha256": "1" * 64}))
    monkeypatch.setattr(cloud_sync, "pull_server_from_cloud", lambda *_a, **_kw: (pulled.append(True) or (True, "OK")))
    ok_s, _m, _o, _ep, rec_sha, did_pull = handover._sync_newer_cloud_snapshot_before_recover(cfg, own)
    assert ok_s is True
    assert did_pull is False
    assert pulled == []
    assert rec_sha == "2" * 64

    # ZBH-005: refuse recovery when Cloud reports another host actively running Minecraft
    monkeypatch.setattr(cloud_sync, "fetch_cloud_state", lambda _c: (True, "OK", {"owner_id": "host-c", "mc_state": "running", "sync_state": "dirty", "epoch": 6, "manifest_sha256": "3" * 64}))
    ok_c, msg_c, *_ = handover._sync_newer_cloud_snapshot_before_recover(cfg, {"owner_id": "host-a", "epoch": 5, "last_manifest_sha256": "1" * 64})
    assert ok_c is False
    assert "host-c" in msg_c and "running" in msg_c.lower()


def test_zbh_007_008_034_s3_client_fixes(tmp_path: Path):
    # ZBH-034: AWS path-style region & default port stripped from Host
    assert s3_client.infer_s3_region("https://s3.eu-central-1.amazonaws.com", "") == "eu-central-1"
    _, h_port = s3_client._sign_s3_headers(
        {"endpoint": "https://s3.amazonaws.com:443", "bucket": "b", "region": "us-east-1", "access_key": "K", "secret_key": "S"},
        "GET", "k",
    )
    _, h_plain = s3_client._sign_s3_headers(
        {"endpoint": "https://S3.AMAZONAWS.COM", "bucket": "b", "region": "us-east-1", "access_key": "K", "secret_key": "S"},
        "GET", "k",
    )
    # Signed request headers should produce identical signature for same timestamp (verify via fixed now_utc)
    import datetime
    now = datetime.datetime(2027, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)
    _, h1 = s3_client._sign_s3_headers(
        {"endpoint": "https://s3.amazonaws.com:443", "bucket": "b", "region": "us-east-1", "access_key": "K", "secret_key": "S"},
        "GET", "k", now_utc=now,
    )
    _, h2 = s3_client._sign_s3_headers(
        {"endpoint": "https://S3.AMAZONAWS.COM", "bucket": "b", "region": "us-east-1", "access_key": "K", "secret_key": "S"},
        "GET", "k", now_utc=now,
    )
    assert h1["Authorization"] == h2["Authorization"]
    assert h_port and h_plain

    # ZBH-007: upload_file single-PUT forwards extra_headers into sign_fn and sends returned required_headers
    fp = tmp_path / "f.bin"
    data = b"HELLO_S3"
    fp.write_bytes(data)
    seen_sign_hdrs = {}
    seen_put_hdrs = {}

    class _FakeResp:
        status_code = 200
        text = ""

    class _FakeSess:
        def put(self, _url, data=b"", headers=None, timeout=120.0, **kwargs):
            assert kwargs.get("allow_redirects") is False
            seen_put_hdrs.update(headers or {})
            return _FakeResp()

    def _sign_fn(op, key, qp, sha, hdrs):
        seen_sign_hdrs.update(hdrs or {})
        out = dict(hdrs or {})
        out["x-amz-meta-test"] = "1"
        return "https://r2.example/put", out

    s3_client.upload_file(_FakeSess(), {}, "objects/x", fp, len(data), expected_sha256=hashlib.sha256(data).hexdigest(), sign_fn=_sign_fn, extra_headers={"If-None-Match": "*"})
    assert seen_sign_hdrs.get("If-None-Match") == "*"
    assert seen_put_hdrs.get("x-amz-meta-test") == "1"
    assert seen_put_hdrs.get("If-None-Match") == "*"

    # ZBH-008: list_objects rejects HTTP 200 <Error>, preserves whitespace in <Key>, stops repeated token
    class _ListResp:
        status_code = 200

        def __init__(self, xml_s: str):
            self.content = xml_s.encode("utf-8")
            self.text = xml_s

    class _ErrSess:
        def get(self, *_a, **_kw):
            return _ListResp("<Error><Code>InternalError</Code><Message>boom</Message></Error>")

    with pytest.raises(RuntimeError, match="unexpected XML root 'Error'"):
        s3_client.list_objects(_ErrSess(), {}, sign_fn=lambda *_a: ("https://x", {}))

    class _LoopSess:
        def get(self, *_a, **_kw):
            return _ListResp("<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>TOK1</NextContinuationToken><Contents><Key>objects/lead </Key><Size>3</Size></Contents></ListBucketResult>")

    with pytest.raises(RuntimeError, match="repeated continuation token"):
        s3_client.list_objects(_LoopSess(), {}, sign_fn=lambda *_a: ("https://x", {}))

    class _WsSess:
        def get(self, *_a, **_kw):
            return _ListResp("<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>objects/lead </Key><Size>3</Size></Contents></ListBucketResult>")

    objs = s3_client.list_objects(_WsSess(), {}, sign_fn=lambda *_a: ("https://x", {}))
    assert "objects/lead " in objs


def test_zbh_009_safe_rmtree_removes_readonly_posix_dir(tmp_path: Path):
    if os.name == "nt":
        pytest.skip("POSIX chmod test")
    ro = tmp_path / "ro_dir"
    ro.mkdir()
    f = ro / "file.txt"
    f.write_text("hi")
    os.chmod(f, 0o444)
    os.chmod(ro, 0o555)
    backup_manager.safe_rmtree(ro)
    assert not ro.exists()


def test_zbh_010_delta_restore_rejects_duplicate_manifest_and_safe_level_name(tmp_path: Path):
    assert backup_manager._safe_level_name("../etc") == "world"
    assert backup_manager._safe_level_name("/abs") == "world"
    assert backup_manager._safe_level_name("my_world") == "my_world"

    arc = tmp_path / "dup.tar.gz"
    meta = json.dumps({"type": "pre_sync_delta", "cluster_id": "c1", "backed_up_files": [], "newly_added": []}).encode("utf-8")
    with tarfile.open(arc, "w:gz") as tf:
        for _ in range(2):
            ti = tarfile.TarInfo(f"./{backup_manager.DELTA_MANIFEST_NAME}")
            ti.size = len(meta)
            tf.addfile(ti, io.BytesIO(meta))
    arc.with_name(arc.name + ".sha256").write_text(f"{backup_manager.sha256_file(arc)}  {arc.name}\n", encoding="utf-8")
    ok, msg = backup_manager.restore_delta_backup(arc, tmp_path / "srv", cluster_id="c1", force=True)
    assert not ok
    assert "duplicate" in msg.lower()


def test_zbh_017_033_process_guard_empty_dir_and_recycled_pid(tmp_path: Path):
    assert process_guard.find_minecraft_java_pids("") == []
    assert process_guard.read_runner_pid("") is None
    srv = tmp_path / "srv"
    srv.mkdir()
    # Store our own non-java pytest PID — must NOT report runner_alive=True!
    (srv / ".mc-runner.pid").write_text(str(os.getpid()), encoding="utf-8")
    rt = process_guard.inspect_minecraft_runtime(srv, server_jar="server.jar", tmux_session="", mc_port=0)
    assert rt["runner_alive"] is False


def test_zbh_027_ed25519_rejects_small_order_keys_and_grant_newlines():
    # Order 1 (identity), order 2 (0, -1), order 4 (±sqrt(-1), 0)
    small_order_keys = [
        (1).to_bytes(32, "little"),
        (ed25519._P - 1).to_bytes(32, "little"),
        (0).to_bytes(32, "little"),
        (1 << 255).to_bytes(32, "little"),
    ]
    for bad_pub in small_order_keys:
        bad_b64 = ed25519.b64u_encode(bad_pub)
        with pytest.raises(ValueError):
            ed25519.normalize_public_key_b64u(bad_b64)
        assert ed25519.verify(bad_pub, b"hello", bad_pub + (0).to_bytes(32, "little")) is False

    seed, _ = ed25519.generate_keypair()
    with pytest.raises(ValueError):
        ed25519.sign_invite_grant(seed, cluster_id="c1", issuer_id="owner", target_node_id="bob\nfake")
    with pytest.raises(ValueError):
        ed25519.sign_transfer_grant(seed, cluster_id="c1", from_owner_id="a", to_owner_id="b", transfer_id="")
    with pytest.raises(ValueError):
        ed25519.b64u_decode("!!!invalid!!!")


def test_zbh_035_verify_manifest_digest_rejects_malformed_and_nondict():
    assert sync_manifest.verify_manifest_digest({"files": {"a": "bad"}, "manifest_sha256": "0" * 64}) is False
    assert sync_manifest.verify_manifest_digest({"files": {}, "empty_dirs": 123, "manifest_sha256": "0" * 64}) is False
    assert sync_manifest.verify_manifest_digest({"files": {}, "digest_version": "bad", "manifest_sha256": "0" * 64}) is False


@pytest.mark.skipif(os.name == "nt", reason="Linux bash updater tested on ubuntu-latest")
def test_zbh_032_update_sh_missing_flag_value_exits_cleanly():
    r = subprocess.run(["bash", "update.sh", "--branch"], capture_output=True, text=True, check=False)
    assert r.returncode == 2
    assert "Missing value for --branch" in r.stderr


def test_zbh_005_recover_allows_offline_crashed_owner_with_confirm(tmp_path: Path, monkeypatch):
    from utils import cloud_sync, cluster_state
    prof = tmp_path / "prof2"
    prof.mkdir()
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(prof))
    monkeypatch.delenv("MC_SERVER_PROFILE", raising=False)
    monkeypatch.delenv("MC_BASE_STATE_DIR", raising=False)
    cfg = {
        "enabled": True,
        "cluster_id": "c1",
        "node_id": "host-b",
        "node_name": "Host B",
        "cluster_secret": "s" * 32,
        "cloud_coordinator_url": "https://coord.example",
        "cloud_auth_mode": "presign",
        "server_dir": str(tmp_path / "srv"),
        "backups_dir": str(tmp_path / "backups"),
        "peers": {"host-a": {"endpoints": ["100.0.0.1:7842"]}},
    }
    cluster_state.save_cluster_config(cfg)
    monkeypatch.setattr(handover, "query_peer_status", lambda *_a, **_kw: (False, "offline", {}))
    monkeypatch.setattr(
        cloud_sync,
        "fetch_cloud_state",
        lambda _c: (True, "OK", {"owner_id": "host-a", "mc_state": "running", "sync_state": "dirty", "epoch": 6, "manifest_sha256": "3" * 64}),
    )
    own = {"owner_id": "host-a", "epoch": 6, "last_manifest_sha256": "3" * 64}
    ok_no_confirm, msg_no, *_ = handover._sync_newer_cloud_snapshot_before_recover(cfg, dict(own), confirm_peer_offline=False)
    assert ok_no_confirm is False and "running" in msg_no.lower()
    ok_confirm, msg_ok, *_ = handover._sync_newer_cloud_snapshot_before_recover(cfg, dict(own), confirm_peer_offline=True)
    assert ok_confirm is True, msg_ok


def test_zbh_031_tui_detect_mc_log_stage_tails_large_log(tmp_path: Path):
    from utils import tui
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    log_file = log_dir / "latest.log"
    # >16 KB old noise followed by final Done marker inside tail window
    old_chunk = ("[00:00:00] [Server thread/INFO]: Preparing spawn area: 1%\n" * 400).encode("utf-8")
    tail_chunk = b"[00:01:00] [Server thread/INFO]: Done (12.345s)! For help, type \"help\"\n"
    log_file.write_bytes(old_chunk + tail_chunk)
    assert tui.detect_mc_log_stage(tmp_path, 5.0) == "Server ready, verifying port..."


def test_zbh_020_021_022_024_028_038_worker_js_hardening():
    import json
    import shutil
    import time

    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")

    sk_alice, pk_alice = ed25519.generate_keypair()
    sk_bob, pk_bob = ed25519.generate_keypair()
    pk_alice_b64 = ed25519.b64u_encode(pk_alice)
    pk_bob_b64 = ed25519.b64u_encode(pk_bob)

    def _sign_hdr(node_id: str, seed: bytes, pub_b64: str, action: str, body_bytes: bytes, nonce: str) -> dict[str, str]:
        ts = str(int(time.time()))
        bhash = hashlib.sha256(body_bytes).hexdigest()
        canon = f"{ts}\n{nonce}\n{node_id}\nPOST\n{action}\n{bhash}".encode("utf-8")
        sig = ed25519.b64u_encode(ed25519.sign(seed, canon))
        return {
            "Content-Type": "application/json",
            "X-MC-Node-Id": node_id,
            "X-MC-Node-Ts": ts,
            "X-MC-Node-Nonce": nonce,
            "X-MC-Node-PubKey": pub_b64,
            "X-MC-Node-Sig": sig,
        }

    # ZBH-020: bootstrap admins with mismatched cluster_owner -> owner becomes admins[0]
    b_reg_alice = json.dumps({
        "node_id": "alice",
        "node_name": "Alice",
        "public_key": pk_alice_b64,
        "admins": ["alice"],
        "cluster_owner": "spoofed-owner",
    }).encode("utf-8")
    h_reg_alice = _sign_hdr("alice", sk_alice, pk_alice_b64, "register-peer", b_reg_alice, "n-reg-a-1")

    # ZBH-038: already-pinned alice updates her own endpoints with signed register-peer (must NOT replay-403!)
    b_reg_alice2 = json.dumps({
        "node_id": "alice",
        "node_name": "Alice New",
        "public_key": pk_alice_b64,
        "endpoints": ["100.1.2.3:7842"],
    }).encode("utf-8")
    h_reg_alice2 = _sign_hdr("alice", sk_alice, pk_alice_b64, "register-peer", b_reg_alice2, "n-reg-a-2")

    # Admin-approved bob registration
    b_reg_bob = json.dumps({"node_id": "bob", "node_name": "Bob", "public_key": pk_bob_b64}).encode("utf-8")
    h_reg_bob = _sign_hdr("alice", sk_alice, pk_alice_b64, "register-peer", b_reg_bob, "n-reg-b-1")

    # Alice acquires (running, dirty) then reserves pushing
    b_acq_alice = json.dumps({"requester_id": "alice", "requester_name": "Alice"}).encode("utf-8")
    h_acq_alice = _sign_hdr("alice", sk_alice, pk_alice_b64, "acquire", b_acq_alice, "n-acq-a-1")
    h_acq_alice2 = _sign_hdr("alice", sk_alice, pk_alice_b64, "acquire", b_acq_alice, "n-acq-a-2")

    # ZBH-022: non-owner bob cannot reserve pushing on dirty state (409)
    b_res_bob_push = json.dumps({"requester_id": "bob", "phase": "pushing"}).encode("utf-8")
    h_res_bob_push = _sign_hdr("bob", sk_bob, pk_bob_b64, "reserve", b_res_bob_push, "n-res-b-1")

    # ZBH-022: cloud_cleanup permission enforced
    b_perm_bob = json.dumps({"requester_id": "alice", "target_id": "bob", "permissions": {"can_cleanup": False}}).encode("utf-8")
    h_perm_bob = _sign_hdr("alice", sk_alice, pk_alice_b64, "set-permissions", b_perm_bob, "n-perm-a-1")
    b_res_bob_clean = json.dumps({"requester_id": "bob", "phase": "cloud_cleanup"}).encode("utf-8")
    h_res_bob_clean = _sign_hdr("bob", sk_bob, pk_bob_b64, "reserve", b_res_bob_clean, "n-res-b-2")

    # ZBH-028: release-reserve requires Ed25519 when roles active
    b_rel_bob = json.dumps({"node_id": "bob", "lease_id": "lease1"}).encode("utf-8")

    # ZBH-024: alice reserves pushing (NOT handover); commit-transfer by bob must be blocked (409)
    b_res_alice_push = json.dumps({"requester_id": "alice", "phase": "pushing"}).encode("utf-8")
    h_res_alice_push = _sign_hdr("alice", sk_alice, pk_alice_b64, "reserve", b_res_alice_push, "n-res-a-1")
    b_stop_alice = json.dumps({"node_id": "alice"}).encode("utf-8")
    h_stop_alice = _sign_hdr("alice", sk_alice, pk_alice_b64, "mark-stopped", b_stop_alice, "n-stop-a-1")
    b_commit_bob = json.dumps({
        "from_owner_id": "alice",
        "new_owner_id": "bob",
        "new_owner_name": "Bob",
        "expected_epoch": 2,
    }).encode("utf-8")
    h_commit_bob = _sign_hdr("bob", sk_bob, pk_bob_b64, "commit-transfer", b_commit_bob, "n-cmt-b-1")

    # ZBH-021: HMAC nonce equal to Ed25519 key format must NOT collide
    b_rel_alice = json.dumps({"node_id": "alice"}).encode("utf-8")
    h_rel_alice = _sign_hdr("alice", sk_alice, pk_alice_b64, "release-reserve", b_rel_alice, "n-rel-a-1")
    h_rel_alice["X-MC-Cluster-Nonce"] = '["ed","alice","n-rel-a-1"]'
    h_rel_alice["X-MC-Cluster-TS"] = str(int(time.time()))

    tc = json.dumps({
        "b_reg_alice": b_reg_alice.decode(), "h_reg_alice": h_reg_alice,
        "b_reg_alice2": b_reg_alice2.decode(), "h_reg_alice2": h_reg_alice2,
        "b_reg_bob": b_reg_bob.decode(), "h_reg_bob": h_reg_bob,
        "b_acq_alice": b_acq_alice.decode(), "h_acq_alice": h_acq_alice, "h_acq_alice2": h_acq_alice2,
        "b_res_bob_push": b_res_bob_push.decode(), "h_res_bob_push": h_res_bob_push,
        "b_perm_bob": b_perm_bob.decode(), "h_perm_bob": h_perm_bob,
        "b_res_bob_clean": b_res_bob_clean.decode(), "h_res_bob_clean": h_res_bob_clean,
        "b_rel_bob": b_rel_bob.decode(),
        "b_res_alice_push": b_res_alice_push.decode(), "h_res_alice_push": h_res_alice_push,
        "b_stop_alice": b_stop_alice.decode(), "h_stop_alice": h_stop_alice,
        "b_commit_bob": b_commit_bob.decode(), "h_commit_bob": h_commit_bob,
        "b_rel_alice": b_rel_alice.decode(), "h_rel_alice": h_rel_alice,
    })

    js = f"""
import {{ readFileSync }} from "node:fs";
const tc = {tc};
const src = readFileSync("cloudflare_worker/worker.js", "utf8");
const patched = src.replace(/^import\\s+.*from\\s+["']cloudflare:workers["'];\\s*$/m, "class DurableObject {{ constructor(ctx, env) {{ this.ctx = ctx; this.env = env; }} }}");
const {{ ClusterLockDO }} = await import("data:text/javascript;base64," + Buffer.from(patched, "utf8").toString("base64"));
let saved = null;
const seen = new Map();
const fakeCtx = {{
  blockConcurrencyWhile: (fn) => fn(),
  storage: {{
    sql: {{
      exec: (sql, ...args) => {{
        if (sql.startsWith("SELECT payload")) return {{ toArray: () => saved ? [{{ payload: saved }}] : [] }};
        if (sql.startsWith("INSERT OR REPLACE INTO cluster_state")) saved = args[0];
        if (sql.startsWith("SELECT 1 FROM seen_nonces")) return {{ toArray: () => seen.has(args[0]) ? [{{ 1: 1 }}] : [] }};
        if (sql.startsWith("INSERT INTO seen_nonces")) seen.set(args[0], args[1]);
        return {{ toArray: () => [] }};
      }}
    }}
  }}
}};
const doObj = new ClusterLockDO(fakeCtx, {{}});
async function post(action, body, hdrs = {{}}) {{
  const r = await doObj.fetch(new Request("https://do.internal/c1/" + action, {{ method: "POST", body, headers: hdrs }}));
  return {{ status: r.status, data: await r.json() }};
}}
let r = await post("register-peer", tc.b_reg_alice, tc.h_reg_alice);
if (r.status !== 200) throw new Error("ZBH-020 reg alice: " + JSON.stringify(r));
if (r.data.state.cluster_owner !== "alice") throw new Error("ZBH-020 expected cluster_owner=alice, got " + r.data.state.cluster_owner);

r = await post("register-peer", tc.b_reg_alice2, tc.h_reg_alice2);
if (r.status !== 200 || r.data.state.peers.alice.name !== "Alice New") throw new Error("ZBH-038 self-update failed: " + JSON.stringify(r));

r = await post("register-peer", tc.b_reg_bob, tc.h_reg_bob);
if (r.status !== 200) throw new Error("reg bob failed: " + JSON.stringify(r));

r = await post("acquire", tc.b_acq_alice, tc.h_acq_alice);
if (r.status !== 200) throw new Error("acquire alice failed: " + JSON.stringify(r));
// ZBH-028: double acquire by same running owner preserves pre_start
r = await post("acquire", tc.b_acq_alice, tc.h_acq_alice2);
if (r.status !== 200) throw new Error("double acquire failed: " + JSON.stringify(r));
if (r.data.state.pre_start !== null) throw new Error("ZBH-028 pre_start clobbered: " + JSON.stringify(r.data.state.pre_start));

// ZBH-022: non-owner reserve pushing on dirty state -> 409
r = await post("reserve", tc.b_res_bob_push, tc.h_res_bob_push);
if (r.status !== 409) throw new Error("ZBH-022 expected 409 got " + JSON.stringify(r));

// ZBH-022: cloud_cleanup permission enforced -> 403
r = await post("set-permissions", tc.b_perm_bob, tc.h_perm_bob);
if (r.status !== 200) throw new Error("set-permissions failed: " + JSON.stringify(r));
r = await post("reserve", tc.b_res_bob_clean, tc.h_res_bob_clean);
if (r.status !== 403) throw new Error("ZBH-022 cloud_cleanup expected 403 got " + JSON.stringify(r));

// ZBH-028: unsigned release-reserve -> 403 when rolesActive
r = await post("release-reserve", tc.b_rel_bob, {{ "Content-Type": "application/json" }});
if (r.status !== 403) throw new Error("ZBH-028 unsigned release-reserve expected 403 got " + JSON.stringify(r));

// ZBH-024: alice reserves pushing (not handover); bob commit-transfer must be 409
r = await post("mark-stopped", tc.b_stop_alice, tc.h_stop_alice);
if (r.status !== 200) throw new Error("mark-stopped failed: " + JSON.stringify(r));
r = await post("reserve", tc.b_res_alice_push, tc.h_res_alice_push);
if (r.status !== 200) throw new Error("alice reserve pushing failed: " + JSON.stringify(r));
r = await post("commit-transfer", tc.b_commit_bob, tc.h_commit_bob);
if (r.status !== 409) throw new Error("ZBH-024 expected 409 got " + JSON.stringify(r));

// ZBH-021: HMAC nonce matching serialized ed nonce does not collide
r = await post("release-reserve", tc.b_rel_alice, tc.h_rel_alice);
if (r.status !== 200) throw new Error("ZBH-021 expected 200 got " + JSON.stringify(r));
if (!seen.has('hmac:["ed","alice","n-rel-a-1"]')) throw new Error("ZBH-021 missing hmac prefix in seen_nonces");
console.log("WORKER_ZBH_OK");
"""
    res = subprocess.run([node, "--input-type=module", "-e", js], capture_output=True, text=True, check=False)
    assert res.returncode == 0 and "WORKER_ZBH_OK" in res.stdout, res.stdout + "\n" + res.stderr


def test_zbh_039_safe_xml_blocks_billion_laughs_and_xxe():
    import xml.etree.ElementTree as ET
    bl = b'<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;">]><ListBucketResult><Contents><Key>&lol2;</Key><Size>1</Size></Contents></ListBucketResult>'
    xxe = b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><ListBucketResult><Contents><Key>&xxe;</Key><Size>1</Size></Contents></ListBucketResult>'
    for bad in (bl, xxe):
        with pytest.raises(ET.ParseError):
            s3_client.safe_xml_fromstring(bad)
    ok_root = s3_client.safe_xml_fromstring(b"<ListBucketResult><Contents><Key>a</Key></Contents></ListBucketResult>")
    assert ok_root.tag == "ListBucketResult"


def test_zbh_040_041_043_wake_proxy_cloud_p2p_and_paused(tmp_path: Path, monkeypatch):
    from utils import cloud_sync, cluster_state, wake_proxy

    prof = tmp_path / "wp"
    prof.mkdir()
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(prof))
    monkeypatch.delenv("MC_SERVER_PROFILE", raising=False)
    monkeypatch.delenv("MC_BASE_STATE_DIR", raising=False)
    cfg = {
        "enabled": True,
        "cluster_id": "c1",
        "node_id": "bob",
        "node_name": "Bob",
        "cluster_secret": "s" * 32,
        "cloud_coordinator_url": "https://coord.example",
        "cloud_auth_mode": "presign",
        "wake_on_join": True,
        "mc_port": 0,
        "peers": {"alice": {"name": "Alice", "endpoints": ["100.1.2.3:7842"]}},
    }
    cluster_state.save_cluster_config(cfg)

    # ZBH-040: Cloud owner detected via fetch_cloud_state (was broken get_cloud_state ImportError)
    monkeypatch.setattr(
        cloud_sync,
        "fetch_cloud_state",
        lambda _c: (True, "OK", {"owner_id": "alice", "owner_name": "Alice", "mc_state": "running", "joining_addresses": {"tailscale": "100.1.2.3:25565"}}),
    )
    info = wake_proxy.resolve_active_remote_host(cfg)
    assert info is not None and info["node_id"] == "alice" and info["host"] == "100.1.2.3"

    # ZBH-041: P2P fallback unpacks (ok, msg, data) properly
    cfg_p2p = dict(cfg, cloud_coordinator_url="", cloud_auth_mode="")
    monkeypatch.setattr(
        cluster_state,
        "query_peer_status",
        lambda *_a, **_kw: (True, "OK", {"runtime": {"running": True}, "ownership": {"owner_name": "Alice", "joining_addresses": {"tailscale": "100.1.2.3:25565"}}}),
    )
    info_p2p = wake_proxy.resolve_active_remote_host(cfg_p2p)
    assert info_p2p is not None and info_p2p["node_id"] == "alice" and info_p2p["host"] == "100.1.2.3"

    # ZBH-043: WakeProxyManager.sync() refuses to listen while mc_state == "paused"
    cluster_state.save_ownership({"owner_id": "bob", "mc_state": "paused"})
    class _IdleMC:
        def is_running(self): return False
    mgr = wake_proxy.WakeProxyManager(_IdleMC(), cfg_loader=lambda: dict(cfg_p2p, mc_port=25599))
    st = mgr.sync()
    assert st["listening"] is False
    mgr.stop()


def test_zbh_wizard_invite_grant_and_presign_secret_clear(tmp_path: Path, monkeypatch):
    import setup_wizard
    from utils import cluster_state

    prof = tmp_path / "wiz"
    prof.mkdir()
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(prof))
    monkeypatch.delenv("MC_SERVER_PROFILE", raising=False)
    monkeypatch.delenv("MC_BASE_STATE_DIR", raising=False)
    cfg = {
        "enabled": True,
        "cluster_id": "c1",
        "node_id": "alice",
        "node_name": "Alice",
        "cluster_secret": "s" * 32,
        "cloud_coordinator_url": "https://coord.example",
        "cloud_auth_mode": "presign",
        "cloud_storage_type": "presign",
    }
    cluster_state.save_cluster_config(cfg)
    tok = setup_wizard.build_invite_token(cfg, {"owner_id": "alice", "owner_name": "Alice", "epoch": 1})
    payload = setup_wizard.decode_invite_token(tok)
    assert isinstance(payload.get("invite_grant"), dict)
    assert payload["invite_grant"]["issuer_id"] == "alice"
    assert payload["invite_grant"]["cluster_id"] == "c1"


def test_zbh_018_025_026_worker_v2_sig_and_streaming_body():
    import json
    import shutil
    import time

    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")

    sk_a, pk_a = ed25519.generate_keypair()
    pk_a_b64 = ed25519.b64u_encode(pk_a)
    ts = str(int(time.time()))
    body_b = json.dumps({"node_id": "alice", "node_name": "Alice", "public_key": pk_a_b64, "admins": ["alice"]}).encode("utf-8")
    bhash = hashlib.sha256(body_b).hexdigest()
    # v2 canonical includes clusterId
    canon_c1 = f"{ts}\nn-v2-1\nc1\nalice\nPOST\nregister-peer\n{bhash}".encode("utf-8")
    sig_c1 = ed25519.b64u_encode(ed25519.sign(sk_a, canon_c1))

    hdrs = {
        "Content-Type": "application/json",
        "X-MC-Node-Id": "alice",
        "X-MC-Node-Ts": ts,
        "X-MC-Node-Nonce": "n-v2-1",
        "X-MC-Node-PubKey": pk_a_b64,
        "X-MC-Node-Sig": sig_c1,
        "X-MC-Ed-Sig-Ver": "2",
    }
    tc = json.dumps({"body": body_b.decode(), "hdrs": hdrs})
    js = f"""
import {{ readFileSync }} from "node:fs";
const tc = {tc};
const src = readFileSync("cloudflare_worker/worker.js", "utf8");
const patched = src.replace(/^import\\s+.*from\\s+["']cloudflare:workers["'];\\s*$/m, "class DurableObject {{ constructor(ctx, env) {{ this.ctx = ctx; this.env = env; }} }}");
const mod = await import("data:text/javascript;base64," + Buffer.from(patched, "utf8").toString("base64"));
const {{ ClusterLockDO }} = mod;
const workerEntry = mod.default;

// ZBH-026: missing HMAC headers rejected BEFORE reading body stream
const bigResp = await workerEntry.fetch(
  new Request("https://w.example/v1/cluster/c1/state", {{ method: "POST", body: "{{}}" }}),
  {{ CLUSTER_SECRET: "secret123", CLUSTER_DO: {{ getByName: () => ({{ fetch: () => {{ throw new Error("should not reach DO"); }} }}) }} }}
);
if (bigResp.status !== 401) throw new Error("ZBH-026 expected 401 got " + bigResp.status);

// ZBH-018: v2 signature binds clusterId — valid for c1, rejected for c2
let saved = null;
const seen = new Map();
const fakeCtx = {{
  blockConcurrencyWhile: (fn) => fn(),
  storage: {{
    sql: {{
      exec: (sql, ...args) => {{
        if (sql.startsWith("SELECT payload")) return {{ toArray: () => saved ? [{{ payload: saved }}] : [] }};
        if (sql.startsWith("INSERT OR REPLACE INTO cluster_state")) saved = args[0];
        if (sql.startsWith("SELECT 1 FROM seen_nonces")) return {{ toArray: () => seen.has(args[0]) ? [{{ 1: 1 }}] : [] }};
        if (sql.startsWith("INSERT INTO seen_nonces")) seen.set(args[0], args[1]);
        return {{ toArray: () => [] }};
      }}
    }}
  }}
}};
const doObj = new ClusterLockDO(fakeCtx, {{}});
const rWrong = await doObj.fetch(new Request("https://do.internal/c2/register-peer", {{ method: "POST", body: tc.body, headers: tc.hdrs }}));
if (rWrong.status !== 403) throw new Error("ZBH-018 expected 403 on wrong clusterId got " + rWrong.status);
const rRight = await doObj.fetch(new Request("https://do.internal/c1/register-peer", {{ method: "POST", body: tc.body, headers: tc.hdrs }}));
if (rRight.status !== 200) throw new Error("ZBH-018 expected 200 on right clusterId got " + rRight.status);
console.log("WORKER_V2_OK");
"""
    res = subprocess.run([node, "--input-type=module", "-e", js], capture_output=True, text=True, check=False)
    assert res.returncode == 0 and "WORKER_V2_OK" in res.stdout, res.stdout + "\n" + res.stderr


@pytest.mark.skipif(os.name == "nt", reason="POSIX 0600 file mode bits tested on ubuntu-latest")
def test_zbh_048_atomic_write_json_mode_0600(tmp_path: Path):
    import stat
    from utils import cluster_state
    p = tmp_path / "secret.json"
    cluster_state._atomic_write_json(p, {"secret": "hidden"})
    mode = stat.S_IMODE(p.stat().st_mode)
    assert mode == 0o600, oct(mode)


def test_zbh_final_audit_regressions(tmp_path: Path, monkeypatch):
    import io
    import json
    import tarfile

    # 1. restore_delta_backup safely replaces an existing directory with a backed-up regular file
    srv = tmp_path / "srv"
    (srv / "foo").mkdir(parents=True)
    (srv / "foo" / "stale.txt").write_bytes(b"OLD_DIR_FILE")
    arc = tmp_path / "pre-sync-delta-2027-01-01_00-00-00.tar.gz"
    file_bytes = b"RESTORED_FILE"
    f_sha = hashlib.sha256(file_bytes).hexdigest()
    manifest = json.dumps({
        "type": "pre_sync_delta",
        "backed_up_files": ["foo"],
        "newly_added": [],
        "file_hashes": {"foo": f_sha},
    }).encode("utf-8")
    with tarfile.open(arc, "w:gz") as tf:
        mi = tarfile.TarInfo(backup_manager.DELTA_MANIFEST_NAME)
        mi.size = len(manifest)
        tf.addfile(mi, io.BytesIO(manifest))
        fi = tarfile.TarInfo("foo")
        fi.size = len(file_bytes)
        tf.addfile(fi, io.BytesIO(file_bytes))
    arc_sha = hashlib.sha256(arc.read_bytes()).hexdigest()
    (tmp_path / f"{arc.name}.sha256").write_text(f"{arc_sha}  {arc.name}\n", encoding="utf-8")
    ok_d, msg_d = backup_manager.restore_delta_backup(arc, srv)
    assert ok_d is True, msg_d
    assert (srv / "foo").is_file() and (srv / "foo").read_bytes() == file_bytes

    # 2. recover_ownership tolerates malformed peer epoch string without crashing
    from utils import cloud_sync, cluster_state
    prof = tmp_path / "prof_ep"
    prof.mkdir()
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(prof))
    monkeypatch.delenv("MC_SERVER_PROFILE", raising=False)
    monkeypatch.delenv("MC_BASE_STATE_DIR", raising=False)
    cfg = {
        "enabled": True,
        "cluster_id": "c1",
        "node_id": "host-b",
        "node_name": "Host B",
        "cluster_secret": "s" * 32,
        "server_dir": str(srv),
        "backups_dir": str(tmp_path / "bkp"),
        "peers": {"host-a": {"endpoints": ["100.0.0.1:7842"]}, "host-c": {"endpoints": ["100.0.0.2:7842"]}},
    }
    cluster_state.save_cluster_config(cfg)
    cluster_state.save_ownership({"owner_id": "host-a", "epoch": 2})
    monkeypatch.setattr(cloud_sync, "cloud_configured", lambda _c: False)
    monkeypatch.setattr(
        handover,
        "query_peer_status",
        lambda _c, pid, **_kw: (True, "OK", {"runtime": {"running": False}, "ownership": {"epoch": "bad"}}) if pid == "host-c" else (False, "offline", {}),
    )
    ok_rec, msg_rec, _ = handover.recover_ownership(cfg, confirm_peer_offline=True)
    assert ok_rec is True, msg_rec

    # 3. safe_rmtree does not chmod external symlink target
    ext_target = tmp_path / "external.txt"
    ext_target.write_bytes(b"EXT")
    os.chmod(ext_target, 0o444)
    tree = tmp_path / "tree"
    tree.mkdir()
    lnk = tree / "link"
    lnk.symlink_to(ext_target)
    chmod_calls = []
    orig_chmod = os.chmod
    monkeypatch.setattr(os, "chmod", lambda p, m: (chmod_calls.append(str(p)), orig_chmod(p, m)))
    backup_manager.safe_rmtree(tree)
    assert str(lnk) not in chmod_calls and str(ext_target) not in chmod_calls
    orig_chmod(ext_target, 0o644)


def test_zbh_057_worker_register_peer_blocks_unpinned_header_spoof():
    import json
    import shutil
    import time

    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")

    sk_owner, pk_owner = ed25519.generate_keypair()
    sk_bob, pk_bob = ed25519.generate_keypair()
    pk_owner_b64 = ed25519.b64u_encode(pk_owner)
    pk_bob_b64 = ed25519.b64u_encode(pk_bob)

    def _sign_hdr(node_id: str, seed: bytes, pub_b64: str, action: str, body_bytes: bytes, nonce: str) -> dict[str, str]:
        ts = str(int(time.time()))
        bhash = hashlib.sha256(body_bytes).hexdigest()
        canon = f"{ts}\n{nonce}\n{node_id}\nPOST\n{action}\n{bhash}".encode("utf-8")
        sig = ed25519.b64u_encode(ed25519.sign(seed, canon))
        return {
            "Content-Type": "application/json",
            "X-MC-Node-Id": node_id,
            "X-MC-Node-Ts": ts,
            "X-MC-Node-Nonce": nonce,
            "X-MC-Node-PubKey": pub_b64,
            "X-MC-Node-Sig": sig,
        }

    b_reg_owner = json.dumps({
        "node_id": "owner",
        "node_name": "Real Owner",
        "endpoints": ["100.1.1.1:7842"],
        "public_key": pk_owner_b64,
        "admins": ["owner"],
    }).encode("utf-8")
    h_reg_owner = _sign_hdr("owner", sk_owner, pk_owner_b64, "register-peer", b_reg_owner, "n-sh-1")

    b_spoof = json.dumps({
        "node_id": "owner",
        "node_name": "Pwned",
        "endpoints": ["6.6.6.6:7842"],
    }).encode("utf-8")

    b_reg_owner_ok = json.dumps({
        "node_id": "owner",
        "node_name": "Real Owner Updated",
        "endpoints": ["100.1.1.2:7842"],
        "public_key": pk_owner_b64,
    }).encode("utf-8")
    h_reg_owner_ok = _sign_hdr("owner", sk_owner, pk_owner_b64, "register-peer", b_reg_owner_ok, "n-sh-2")

    # Add bob, have bob acquire (running), then owner removes bob -> must succeed with warning
    b_reg_bob = json.dumps({"node_id": "bob", "node_name": "Bob", "public_key": pk_bob_b64}).encode("utf-8")
    h_reg_bob = _sign_hdr("owner", sk_owner, pk_owner_b64, "register-peer", b_reg_bob, "n-sh-3")
    b_acq_bob = json.dumps({"requester_id": "bob", "requester_name": "Bob"}).encode("utf-8")
    h_acq_bob = _sign_hdr("bob", sk_bob, pk_bob_b64, "acquire", b_acq_bob, "n-sh-4")
    b_rm_bob = json.dumps({"requester_id": "owner", "node_id": "bob"}).encode("utf-8")
    h_rm_bob = _sign_hdr("owner", sk_owner, pk_owner_b64, "remove-peer", b_rm_bob, "n-sh-5")

    tc = json.dumps({
        "b_reg_owner": b_reg_owner.decode(), "h_reg_owner": h_reg_owner,
        "b_spoof": b_spoof.decode(),
        "b_reg_owner_ok": b_reg_owner_ok.decode(), "h_reg_owner_ok": h_reg_owner_ok,
        "b_reg_bob": b_reg_bob.decode(), "h_reg_bob": h_reg_bob,
        "b_acq_bob": b_acq_bob.decode(), "h_acq_bob": h_acq_bob,
        "b_rm_bob": b_rm_bob.decode(), "h_rm_bob": h_rm_bob,
    })

    js = f"""
import {{ readFileSync }} from "node:fs";
const tc = {tc};
const src = readFileSync("cloudflare_worker/worker.js", "utf8");
const patched = src.replace(/^import\\s+.*from\\s+["']cloudflare:workers["'];\\s*$/m, "class DurableObject {{ constructor(ctx, env) {{ this.ctx = ctx; this.env = env; }} }}");
const {{ ClusterLockDO }} = await import("data:text/javascript;base64," + Buffer.from(patched, "utf8").toString("base64"));
let saved = null;
const seen = new Map();
const fakeCtx = {{
  blockConcurrencyWhile: (fn) => fn(),
  storage: {{ sql: {{ exec: (sql, ...args) => {{
    if (sql.startsWith("SELECT payload")) return {{ toArray: () => saved ? [{{ payload: saved }}] : [] }};
    if (sql.startsWith("INSERT OR REPLACE INTO cluster_state")) saved = args[0];
    if (sql.startsWith("SELECT 1 FROM seen_nonces")) return {{ toArray: () => seen.has(args[0]) ? [{{ 1: 1 }}] : [] }};
    if (sql.startsWith("INSERT INTO seen_nonces")) seen.set(args[0], args[1]);
    return {{ toArray: () => [] }};
  }} }} }}
}};
const doObj = new ClusterLockDO(fakeCtx, {{}});
async function post(action, body, hdrs = {{}}) {{
  const r = await doObj.fetch(new Request("https://do.internal/c1/" + action, {{ method: "POST", body, headers: hdrs }}));
  return {{ status: r.status, data: await r.json() }};
}}
let r = await post("register-peer", tc.b_reg_owner, tc.h_reg_owner);
if (r.status !== 200) throw new Error("reg owner failed: " + JSON.stringify(r));

// Attack 1: unsigned spoof -> 403
r = await post("register-peer", tc.b_spoof, {{ "Content-Type": "application/json" }});
if (r.status !== 403) throw new Error("unsigned spoof expected 403 got " + r.status);

// Attack 2: unpinned X-MC-Node-Id: nobody + body.node_id: owner -> MUST be 403!
r = await post("register-peer", tc.b_spoof, {{ "Content-Type": "application/json", "X-MC-Node-Id": "nobody" }});
if (r.status !== 403) throw new Error("nobody header spoof expected 403 got " + JSON.stringify(r));

// Verify owner entry completely unchanged
const cur = JSON.parse(saved);
if (cur.peers.owner.name !== "Real Owner" || cur.peers.owner.endpoints[0] !== "100.1.1.1:7842") {{
  throw new Error("owner overwritten: " + JSON.stringify(cur.peers.owner));
}}

// Genuine signed owner self-update still works
r = await post("register-peer", tc.b_reg_owner_ok, tc.h_reg_owner_ok);
if (r.status !== 200 || r.data.state.peers.owner.endpoints[0] !== "100.1.1.2:7842") {{
  throw new Error("owner self-update failed: " + JSON.stringify(r));
}}

// Removing an actively hosting member succeeds with clear warning
r = await post("register-peer", tc.b_reg_bob, tc.h_reg_bob);
if (r.status !== 200) throw new Error("reg bob failed: " + JSON.stringify(r));
r = await post("acquire", tc.b_acq_bob, tc.h_acq_bob);
if (r.status !== 200) throw new Error("acq bob failed: " + JSON.stringify(r));
r = await post("remove-peer", tc.b_rm_bob, tc.h_rm_bob);
if (r.status !== 200 || !String(r.data.warning || "").includes("actively hosting")) {{
  throw new Error("expected active-host warning on remove-peer, got " + JSON.stringify(r));
}}
console.log("ZBH_057_OK");
"""
    res = subprocess.run([node, "--input-type=module", "-e", js], capture_output=True, text=True, check=False)
    assert res.returncode == 0 and "ZBH_057_OK" in res.stdout, res.stdout + "\n" + res.stderr


def test_zbh_058_final_hardening_pass(tmp_path: Path, monkeypatch):
    import json
    import shutil
    import mc_cli
    import setup_wizard
    from utils import cluster_state

    # 1. mc_cli._extract_server_override stops at '--'
    prof, cleaned, err = mc_cli._extract_server_override(["--server", "smp1", "kick", "--", "--server", "literal"])
    assert err == "" and prof == "smp1" and cleaned == ["kick", "--", "--server", "literal"]

    # 2. setup_wizard rejects min_ram > max_ram and invalid host server_jar
    srv = tmp_path / "srv"
    srv.mkdir()
    (srv / "world").mkdir()
    (srv / "server.jar").write_bytes(b"JAR")
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(tmp_path / "st"))
    monkeypatch.delenv("MC_SERVER_PROFILE", raising=False)
    monkeypatch.delenv("MC_BASE_STATE_DIR", raising=False)
    assert setup_wizard.run_setup_wizard(role="host", cluster_name="t", server_path=str(srv), server_jar="server.jar", min_ram="8G", max_ram="4G", non_interactive=True) == 1
    assert setup_wizard.run_setup_wizard(role="host", cluster_name="t", server_path=str(srv), server_jar="../evil.jar", min_ram="2G", max_ram="4G", non_interactive=True) == 1

    # 3. worker.js advertises ed25519_sig_v2 and hashes >128-char nonces (no prefix collision)
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    js = r"""
import { readFileSync } from "node:fs";
const src = readFileSync("cloudflare_worker/worker.js", "utf8");
const patched = src.replace(/^import\s+.*from\s+["']cloudflare:workers["'];\s*$/m, "class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }");
const { ClusterLockDO } = await import("data:text/javascript;base64," + Buffer.from(patched, "utf8").toString("base64"));
let saved = null;
const seen = new Map();
const fakeCtx = {
  blockConcurrencyWhile: (fn) => fn(),
  storage: { sql: { exec: (sql, ...args) => {
    if (sql.startsWith("SELECT payload")) return { toArray: () => saved ? [{ payload: saved }] : [] };
    if (sql.startsWith("INSERT OR REPLACE INTO cluster_state")) saved = args[0];
    if (sql.startsWith("SELECT 1 FROM seen_nonces")) return { toArray: () => seen.has(args[0]) ? [{ 1: 1 }] : [] };
    if (sql.startsWith("INSERT INTO seen_nonces")) seen.set(args[0], args[1]);
    return { toArray: () => [] };
  } } }
};
const doObj = new ClusterLockDO(fakeCtx, {});
const pref = "a".repeat(140);
const r1 = await doObj.fetch(new Request("https://do.internal/c1/capabilities", { method: "GET", headers: { "X-MC-Cluster-Nonce": pref + "1" } }));
const d1 = await r1.json();
if (r1.status !== 200 || d1.capabilities?.ed25519_sig_v2 !== true) throw new Error("missing ed25519_sig_v2 cap: " + JSON.stringify(d1));
const r2 = await doObj.fetch(new Request("https://do.internal/c1/capabilities", { method: "GET", headers: { "X-MC-Cluster-Nonce": pref + "2" } }));
if (r2.status !== 200) throw new Error("distinct >128-char nonces collided! status=" + r2.status);
console.log("ZBH_058_OK");
"""
    res = subprocess.run([node, "--input-type=module", "-e", js], capture_output=True, text=True, check=False)
    assert res.returncode == 0 and "ZBH_058_OK" in res.stdout, res.stdout + "\n" + res.stderr

    # 4. cmd_pair_join rolls back config when register_cloud_peer fails
    import argparse
    import base64
    from utils import cli_pairing, cloud_sync
    st2 = tmp_path / "st2"
    st2.mkdir()
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(st2))
    monkeypatch.delenv("MC_SERVER_PROFILE", raising=False)
    monkeypatch.delenv("MC_BASE_STATE_DIR", raising=False)
    monkeypatch.setattr(mc_cli, "ensure_local_agent", lambda *_a, **_kw: (True, "mock"))
    monkeypatch.setattr(mc_cli, "register_cloud_peer", lambda *_a, **_kw: (False, "forbidden", {}))
    monkeypatch.setattr(cloud_sync, "register_cloud_peer", lambda *_a, **_kw: (False, "forbidden", {}))
    tok_raw = base64.urlsafe_b64encode(json.dumps({
        "v": 3,
        "cluster_id": "rb-test",
        "cluster_secret": "s" * 32,
        "cloud_coordinator_url": "https://w.example",
        "cloud_auth_mode": "presign",
        "initial_owner_id": "host-a",
        "peer": {"node_id": "host-a", "endpoints": ["100.1.1.1:7842"]},
    }).encode("utf-8")).decode("ascii")
    args = argparse.Namespace(
        token=f"MCHOST-PAIR-v1:{tok_raw}",
        my_id="joiner-1",
        my_name="Joiner",
        my_ip="",
        port=0,
        smp_root=str(tmp_path / "smp-rb"),
        jar="",
        mc_port=None,
        voicechat_port=None,
        min_ram="",
        max_ram="",
        yes=True,
    )
    cfg_init = cluster_state.load_cluster_config()
    rc = cli_pairing.cmd_pair_join(cfg_init, args)
    assert rc == 1
    assert not (st2 / "cluster_config.json").exists()


def test_zbh_059_remove_peer_warning_and_ram_suffix(tmp_path: Path, monkeypatch, capsys):
    import base64
    import json
    import setup_wizard
    from utils import cloud_sync

    # 1. remove_cloud_peer surfaces Worker warning on stderr
    monkeypatch.setattr(
        cloud_sync,
        "_do_request",
        lambda *_a, **_kw: (True, 200, {"ok": True, "warning": "Removed 'bob' while actively hosting", "state": {}}),
    )
    ok, _msg, _st = cloud_sync.remove_cloud_peer({"node_id": "owner"}, "bob")
    assert ok is True
    assert "actively hosting" in capsys.readouterr().err

    # 2. _validate_ram_spec requires explicit G/M/K suffix & _ram_to_kb handles K/M/G accurately
    assert setup_wizard._validate_ram_spec("4") == ""
    assert setup_wizard._validate_ram_spec("1024") == ""
    assert setup_wizard._validate_ram_spec("4G") == "4G"
    assert setup_wizard._validate_ram_spec("1536m") == "1536M"
    assert setup_wizard._validate_ram_spec("512k") == "512K"
    assert setup_wizard._ram_to_kb("512K") == 512
    assert setup_wizard._ram_to_kb("1M") == 1024
    assert setup_wizard._ram_to_kb("2G") == 2 * 1024 * 1024
    assert setup_wizard._ram_to_kb("512K") < setup_wizard._ram_to_kb("1M")

    # 3. Join wizard rejects min_ram > max_ram and bare digit RAM
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(tmp_path / "wiz-j"))
    monkeypatch.delenv("MC_SERVER_PROFILE", raising=False)
    monkeypatch.delenv("MC_BASE_STATE_DIR", raising=False)
    tok_raw = base64.urlsafe_b64encode(json.dumps({
        "v": 2,
        "cluster_id": "j1",
        "cluster_secret": "s" * 32,
        "initial_owner_id": "host-a",
        "peer": {"node_id": "host-a", "endpoints": ["100.1.1.1:7842"]},
    }).encode("utf-8")).decode("ascii")
    tok = f"MCHOST-PAIR-v1:{tok_raw}"
    assert setup_wizard.run_setup_wizard(role="join", invite_token=tok, server_path=str(tmp_path / "jsrv"), min_ram="8G", max_ram="4G", non_interactive=True) == 1
    assert setup_wizard.run_setup_wizard(role="join", invite_token=tok, server_path=str(tmp_path / "jsrv"), min_ram="4", max_ram="4G", non_interactive=True) == 1


def test_zbh_060_azure_manifest_409_idempotent_retry(tmp_path: Path, monkeypatch):
    from utils import cloud_sync, sync_manifest

    srv = tmp_path / "srv"
    (srv / "world").mkdir(parents=True)
    (srv / "world" / "level.dat").write_bytes(b"WORLD_AZURE_409")
    manifest = sync_manifest.build_manifest(srv)
    manifest_sha = manifest["manifest_sha256"]

    cfg = {
        "enabled": True,
        "cluster_id": "az409",
        "node_id": "host-a",
        "node_name": "HostA",
        "cluster_secret": "s" * 32,
        "cloud_coordinator_url": "https://w.example",
        "cloud_auth_mode": "legacy",
        "cloud_blob_sas_url": "https://acct.blob.core.windows.net/c?sv=2026-04-06&sig=fake",
        "server_dir": str(srv),
        "backups_dir": str(tmp_path / "bkp"),
    }

    monkeypatch.setattr(cloud_sync, "fetch_cloud_state", lambda _c: (True, "OK", {"owner_id": "host-a", "mc_state": "stopped", "sync_state": "dirty", "epoch": 3}))
    monkeypatch.setattr(cloud_sync, "reserve_cloud_start", lambda *_a, **_kw: (True, "OK", {"epoch": 3}))
    monkeypatch.setattr(cloud_sync, "release_cloud_reservation", lambda *_a, **_kw: (True, "OK", {}))
    monkeypatch.setattr(cloud_sync, "_list_container_blobs", lambda *_a, **_kw: {f"objects/{m['sha256']}": {"size": m["size"]} for m in manifest["files"].values()})
    monkeypatch.setattr(cloud_sync, "mark_cloud_synced", lambda *_a, **_kw: (True, "OK", {"epoch": 3, "sync_state": "synced", "manifest_sha256": manifest_sha}))

    def _raise_409(*_a, **_kw):
        raise RuntimeError("Blob upload failed for manifests/x.json (HTTP 409): BlobAlreadyExists")

    monkeypatch.setattr(cloud_sync, "_upload_blob_bytes", _raise_409)

    class _FakeResp:
        def __init__(self, payload: dict):
            self.status_code = 200
            self._payload = payload

        def json(self):
            return self._payload

    class _FakeSess:
        def __init__(self, payload: dict):
            self._payload = payload

        def get(self, *_a, **_kw):
            return _FakeResp(self._payload)

    # Matching digest on Azure HTTP 409 -> idempotent retry succeeds
    monkeypatch.setattr(cloud_sync, "_http_session", lambda: _FakeSess(manifest))
    ok, msg, st = cloud_sync.push_server_to_cloud(cfg, expected_epoch=3)
    assert ok is True, msg
    assert st.get("sync_state") == "synced"

    # Mismatched/corrupt manifest on Azure HTTP 409 -> must fail closed
    bad_manifest = dict(manifest, manifest_sha256="0" * 64)
    monkeypatch.setattr(cloud_sync, "_http_session", lambda: _FakeSess(bad_manifest))
    ok_bad, msg_bad, _ = cloud_sync.push_server_to_cloud(cfg, expected_epoch=3)
    assert ok_bad is False and "HTTP 409" in msg_bad, msg_bad


def test_zbh_061_p2p_cluster_owner_cannot_leave_without_transfer(tmp_path: Path, monkeypatch, capsys):
    import contextlib
    import mc_cli
    from utils import cli_pairing

    srv = tmp_path / "srv"
    srv.mkdir()
    saved_cfgs: list[dict] = []
    saved_owns: list[dict] = []
    base_cfg = {
        "enabled": True,
        "cluster_id": "p2p-owner-leave",
        "node_id": "host-a",
        "node_name": "HostA",
        "cluster_secret": "s" * 32,
        "cluster_owner": "host-a",
        "admins": ["host-a"],
        "peers": {"host-b": {"name": "HostB", "ips": ["100.64.0.2"]}},
        "server_dir": str(srv),
        "backups_dir": str(tmp_path / "bkp"),
    }

    def _fake_save_cfg(cfg_in: dict) -> dict:
        copy = dict(cfg_in)
        saved_cfgs.append(copy)
        return copy

    monkeypatch.setattr(mc_cli, "inspect_minecraft_runtime", lambda *_a, **_kw: {"running": False})
    monkeypatch.setattr(mc_cli, "load_ownership", lambda _c: {"owner_id": "host-b", "mc_state": "running", "epoch": 2})
    monkeypatch.setattr(mc_cli, "save_ownership", lambda own_in, *_a, **_kw: saved_owns.append(dict(own_in)))
    monkeypatch.setattr(mc_cli, "cluster_mutex", lambda **_kw: contextlib.nullcontext())
    monkeypatch.setattr(mc_cli, "cloud_configured", lambda _c: False)
    monkeypatch.setattr(mc_cli, "load_cluster_config", lambda: dict(base_cfg))
    monkeypatch.setattr(mc_cli, "save_cluster_config", _fake_save_cfg)
    monkeypatch.setattr(cli_pairing, "_post_to_peers_parallel", lambda *_a, **_kw: [("host-b", True, "OK")])

    # Cluster Owner A must NOT leave P2P cluster while B is hosting without transferring role first
    rc = cli_pairing.cmd_leave(dict(base_cfg), force_abandon=False)
    err = capsys.readouterr().err
    assert rc == 1
    assert "Cluster Owner" in err and "owner transfer" in err
    assert saved_cfgs == []

    # Admins fallback when cluster_owner is unset also blocks leaving
    cfg_admin_fallback = dict(base_cfg, cluster_owner="", admins=["host-a"])
    assert cli_pairing.cmd_leave(cfg_admin_fallback, force_abandon=False) == 1
    assert saved_cfgs == []

    # Legacy open cluster (no cluster_owner / admins) and --force-abandon remain allowed
    cfg_legacy = dict(base_cfg, cluster_owner="", admins=[])
    assert cli_pairing.cmd_leave(cfg_legacy, force_abandon=False) == 0
    assert saved_cfgs[-1]["enabled"] is False

    saved_cfgs.clear()
    assert cli_pairing.cmd_leave(dict(base_cfg), force_abandon=True) == 0
    assert saved_cfgs[-1]["enabled"] is False


def test_zbh_062_diff_backup_preserves_new_empty_dirs(tmp_path: Path):
    from utils import backup_manager

    srv = tmp_path / "srv"
    bkp = tmp_path / "bkp"
    (srv / "world").mkdir(parents=True)
    (srv / "world" / "level.dat").write_bytes(b"LEVEL_V1")
    (srv / "old_dir").mkdir()
    (srv / "old_dir" / "gone.txt").write_bytes(b"REMOVE_ME")

    full_res = backup_manager.create_verified_tar_backup(srv, bkp, keep=10)
    assert Path(full_res).is_file()

    # After full backup: modify a file, delete old_dir/gone.txt (emptying old_dir), and create new empty world/datapacks
    (srv / "world" / "level.dat").write_bytes(b"LEVEL_V2")
    (srv / "old_dir" / "gone.txt").unlink()
    (srv / "world" / "datapacks").mkdir()

    diff_res = backup_manager.create_differential_tar_backup(srv, bkp, keep=10)
    assert diff_res["archive"] is not None
    diff_archive = Path(diff_res["archive"])

    # Wipe server dir state before restoring diff
    (srv / "world" / "datapacks").rmdir()
    (srv / "world" / "level.dat").write_bytes(b"STALE")

    ok, msg = backup_manager.restore_diff_backup(diff_archive, srv)
    assert ok is True, msg
    assert (srv / "world" / "level.dat").read_bytes() == b"LEVEL_V2"
    assert (srv / "world" / "datapacks").is_dir()
    assert not (srv / "old_dir").exists()


def test_zbh_063_forge_neoforge_preserves_run_script(tmp_path: Path, monkeypatch, capsys):
    import platform
    import setup_wizard

    # Linux Forge/NeoForge folder: run.sh exists and server.jar does not -> must NOT shadow with start.sh
    srv_lin = tmp_path / "forge_lin"
    srv_lin.mkdir()
    (srv_lin / "run.sh").write_text("#!/usr/bin/env bash\njava @user_jvm_args.txt @libraries/args.txt \"$@\"\n", encoding="utf-8")
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    setup_wizard._ensure_launch_script(srv_lin, "server.jar", "2G", "4G")
    assert not (srv_lin / "start.sh").exists()
    assert "run.sh" in capsys.readouterr().out

    # Windows Forge/NeoForge folder: run.bat exists and server.jar does not -> must NOT shadow with start.bat
    srv_win = tmp_path / "forge_win"
    srv_win.mkdir()
    (srv_win / "run.bat").write_text("@echo off\r\njava @user_jvm_args.txt @libraries/args.txt %*\r\n", encoding="utf-8")
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    setup_wizard._ensure_launch_script(srv_win, "server.jar", "2G", "4G")
    assert not (srv_win / "start.bat").exists()
    assert "run.bat" in capsys.readouterr().out

    # Normal jar folder: server.jar exists alongside run.sh -> still creates start.sh
    srv_jar = tmp_path / "jar_srv"
    srv_jar.mkdir()
    (srv_jar / "run.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
    (srv_jar / "server.jar").write_bytes(b"JAR")
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    setup_wizard._ensure_launch_script(srv_jar, "server.jar", "2G", "4G")
    assert (srv_jar / "start.sh").is_file()


def test_expand_compatibility_jar_families_and_scripts(tmp_path: Path):
    import setup_wizard
    from utils.server_controller import ServerController

    root = Path(__file__).resolve().parent.parent
    expected = ("quilt", "folia", "pufferfish", "leaves", "leaf", "mohist", "arclight", "catserver", "magma", "banner", "sponge", "spigot")
    for fam in expected:
        assert any(fam in item for item in setup_wizard._PREFERRED_JAR_ORDER), f"Missing {fam} in _PREFERRED_JAR_ORDER"

    # _resolve_server_jar picks known server jars ahead of arbitrary helper jars
    srv = tmp_path / "srv"
    srv.mkdir()
    (srv / "zzz-helper.jar").write_bytes(b"H")
    (srv / "quilt-server-launch.jar").write_bytes(b"Q")
    resolved = ServerController._resolve_server_jar(srv, "missing.jar")
    assert resolved is not None and resolved.name == "quilt-server-launch.jar"

    for rel in ("update.sh", "linux/uninstall-mch-manager.sh", "update.bat", "windows/uninstall-mch-manager.bat"):
        content = (root / rel).read_text(encoding="utf-8")
        for fam in expected:
            assert fam in content, f"Missing {fam} in {rel}"
        assert "user_jvm_args" in content, f"Missing user_jvm_args in {rel}"

    # Verify CRLF endings preserved on modified Windows scripts
    for rel in ("update.bat", "windows/uninstall-mch-manager.bat", "windows/install-windows.ps1"):
        raw = (root / rel).read_bytes()
        assert b"\r\n" in raw and b"\n" not in raw.replace(b"\r\n", b""), f"Non-CRLF line ending in {rel}"

    # Verify Java 25 hint exists for Java 21-24 Windows users without breaking Java 21
    ps1 = (root / "windows/install-windows.ps1").read_text(encoding="utf-8")
    assert "elseif ($javaMajor -lt 25)" in ps1 and "EclipseAdoptium.Temurin.25.JDK" in ps1

    # Verify additional Linux package managers exist in install-linux.sh
    lin_inst = (root / "linux/install-linux.sh").read_text(encoding="utf-8")
    for pm in ("dnf", "yum", "apt-get", "pacman", "zypper", "apk"):
        assert f"command -v {pm}" in lin_inst, f"Missing {pm} in linux/install-linux.sh"


def test_zbh_064_to_070_startup_eula_sync_and_java_selection(tmp_path: Path, monkeypatch):
    import platform
    import shutil
    from unittest import mock

    import setup_wizard
    from utils import sync_manifest
    from utils.server_controller import ServerController

    # ZBH-064 (#1): Answering No to EULA writes eula=false so start() refuses instead of auto-accepting
    srv_eula = tmp_path / "eula_srv"
    srv_eula.mkdir()
    monkeypatch.setattr(setup_wizard.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(setup_wizard, "_prompt_yes_no", lambda *_a, **_kw: False)
    setup_wizard._prompt_eula_if_needed(srv_eula, non_interactive=False)
    assert (srv_eula / "eula.txt").read_text(encoding="utf-8").strip().lower() == "eula=false"
    ok_e, msg_e = ServerController().start(srv_eula, "server.jar", "-Xms512M")
    assert ok_e is False and "eula is set to false" in msg_e.lower()

    # ZBH-071 (replaces ZBH-065): run.sh/run.bat stay excluded from manifest['files'] for <=v1.2.1 compatibility
    # and compute_sync_plan never adds them to to_delete.
    assert sync_manifest.is_excluded_rel(("run.sh",))
    assert sync_manifest.is_excluded_rel(("run.bat",))
    assert sync_manifest.is_excluded_rel(("start.sh",))
    assert sync_manifest.is_excluded_rel(("start.bat",))
    srv_mix = tmp_path / "mix_srv"
    srv_mix.mkdir()
    (srv_mix / "world").mkdir()
    (srv_mix / "world" / "level.dat").write_bytes(b"MIX")
    (srv_mix / "run.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
    (srv_mix / "run.bat").write_text("@echo off\r\n", encoding="utf-8")
    m_mix = sync_manifest.build_manifest(srv_mix)
    assert "run.sh" not in m_mix["files"] and "run.bat" not in m_mix["files"]
    plan_mix = sync_manifest.compute_sync_plan(m_mix, srv_mix)
    assert "run.sh" not in plan_mix["to_delete"] and "run.bat" not in plan_mix["to_delete"]

    # ZBH-066 (#3) & ZBH-070 (#7): Stale managed start.sh falls through to run.sh with 'nogui'
    srv_nf = tmp_path / "nf_srv"
    srv_nf.mkdir()
    (srv_nf / "eula.txt").write_text("eula=true\n", encoding="utf-8")
    (srv_nf / "start.sh").write_text(
        "#!/usr/bin/env bash\n# passmyworld-managed\nMIN_RAM=2G\nMAX_RAM=4G\nexec java -Xms$MIN_RAM -Xmx$MAX_RAM -XX:+UseG1GC -jar server.jar nogui\n",
        encoding="utf-8",
    )
    (srv_nf / "run.sh").write_text("#!/usr/bin/env bash\necho ok\n", encoding="utf-8")
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    with mock.patch("utils.server_controller.subprocess.Popen") as mock_popen:
        mock_popen.return_value = mock.MagicMock(poll=mock.MagicMock(return_value=None), stdout=iter(()))
        ok_nf, msg_nf = ServerController().start(srv_nf, "server.jar", "-Xms512M")
        assert ok_nf is True, msg_nf
        assert mock_popen.call_args[0][0] == ["bash", "run.sh", "nogui"]

    # ZBH-067 (#4): Stale managed start.sh without run.sh falls through to resolved current JAR
    srv_upd = tmp_path / "upd_srv"
    srv_upd.mkdir()
    (srv_upd / "eula.txt").write_text("eula=true\n", encoding="utf-8")
    (srv_upd / "start.sh").write_text(
        "#!/usr/bin/env bash\n# passmyworld-managed\nMIN_RAM=2G\nMAX_RAM=4G\nexec java -Xms$MIN_RAM -Xmx$MAX_RAM -XX:+UseG1GC -jar old-paper-1.20.jar nogui\n",
        encoding="utf-8",
    )
    (srv_upd / "paper-1.21.4.jar").write_bytes(b"JAR")
    with mock.patch("utils.server_controller.subprocess.Popen") as mock_popen:
        mock_popen.return_value = mock.MagicMock(poll=mock.MagicMock(return_value=None), stdout=iter(()))
        ok_u, msg_u = ServerController().start(srv_upd, "old-paper-1.20.jar", "-Xms512M")
        assert ok_u is True, msg_u
        cmd_u = mock_popen.call_args[0][0]
        assert "-jar" in cmd_u and "paper-1.21.4.jar" in cmd_u and "nogui" in cmd_u

    # Custom (non-managed) start.sh is ALWAYS respected untouched
    srv_cust = tmp_path / "cust_srv"
    srv_cust.mkdir()
    (srv_cust / "eula.txt").write_text("eula=true\n", encoding="utf-8")
    (srv_cust / "start.sh").write_text("#!/usr/bin/env bash\nexec java -jar missing-custom.jar\n", encoding="utf-8")
    (srv_cust / "run.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
    with mock.patch("utils.server_controller.subprocess.Popen") as mock_popen:
        mock_popen.return_value = mock.MagicMock(poll=mock.MagicMock(return_value=None), stdout=iter(()))
        ok_c, msg_c = ServerController().start(srv_cust, "server.jar", "-Xms512M")
        assert ok_c is True, msg_c
        assert mock_popen.call_args[0][0] == ["bash", "start.sh"]

    # ZBH-068 (#5): _discover_java_binary picks Java 25 over Java 21 even when Java 21 is on PATH
    fake_j21 = tmp_path / "jvm" / "java-21" / "bin" / "java"
    fake_j25 = tmp_path / "jvm" / "java-25" / "bin" / "java"
    fake_j21.parent.mkdir(parents=True)
    fake_j25.parent.mkdir(parents=True)
    fake_j21.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_j25.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(shutil, "which", lambda _name: str(fake_j21))
    monkeypatch.setattr(
        ServerController,
        "_java_major_version",
        classmethod(lambda _cls, p: 25 if "java-25" in str(p) else (21 if "java-21" in str(p) else 0)),
    )
    orig_path_cls = Path

    class _FakeJvmGlob:
        def is_dir(self):
            return True

        def glob(self, _pat):
            return [fake_j21, fake_j25]

    with mock.patch("utils.server_controller.Path", side_effect=lambda x: _FakeJvmGlob() if str(x) == "/usr/lib/jvm" else orig_path_cls(x)):
        chosen_java = ServerController._discover_java_binary()
    assert chosen_java == str(fake_j25)

    # ZBH-069 (#6): _resolve_server_jar and _discover_server_jars ignore *-installer.jar
    srv_inst = tmp_path / "inst_srv"
    srv_inst.mkdir()
    (srv_inst / "neoforge-26.3-installer.jar").write_bytes(b"INST")
    assert setup_wizard._discover_server_jars(srv_inst) == []
    assert ServerController._resolve_server_jar(srv_inst, "server.jar") is None

    # ZBH-070 (#7): Windows run.bat also receives 'nogui'
    srv_win_nf = tmp_path / "win_nf"
    srv_win_nf.mkdir()
    (srv_win_nf / "eula.txt").write_text("eula=true\n", encoding="utf-8")
    (srv_win_nf / "run.bat").write_text("@echo off\r\n", encoding="utf-8")
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    with mock.patch("utils.server_controller.subprocess.Popen") as mock_popen:
        mock_popen.return_value = mock.MagicMock(poll=mock.MagicMock(return_value=None), stdout=iter(()))
        ok_wnf, msg_wnf = ServerController().start(srv_win_nf, "server.jar", "-Xms512M")
        assert ok_wnf is True, msg_wnf
        assert mock_popen.call_args[0][0] == ["cmd", "/d", "/s", "/c", "call", "run.bat", "nogui"]


def test_zbh_072_and_073_worker_prestart_and_explicit_eula(tmp_path: Path):
    import json
    import shutil
    import time
    from utils.server_controller import ServerController

    # ZBH-073: missing eula.txt fails closed (never auto-creates eula=true)
    srv_no_eula = tmp_path / "no_eula"
    srv_no_eula.mkdir()
    (srv_no_eula / "server.jar").write_bytes(b"JAR")
    ok_ne, msg_ne = ServerController().start(srv_no_eula, "server.jar", "-Xms512M")
    assert ok_ne is False and "eula.txt" in msg_ne.lower()
    assert not (srv_no_eula / "eula.txt").exists()

    # ZBH-072: worker.js clears pre_start when the same running owner re-acquires after a crash
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")

    sk_you, pk_you = ed25519.generate_keypair()
    sk_fr, pk_fr = ed25519.generate_keypair()
    pk_you_b64 = ed25519.b64u_encode(pk_you)
    pk_fr_b64 = ed25519.b64u_encode(pk_fr)

    def _sign_hdr(node_id: str, seed: bytes, pub_b64: str, action: str, body_bytes: bytes, nonce: str) -> dict[str, str]:
        ts = str(int(time.time()))
        bhash = hashlib.sha256(body_bytes).hexdigest()
        canon = f"{ts}\n{nonce}\n{node_id}\nPOST\n{action}\n{bhash}".encode("utf-8")
        sig = ed25519.b64u_encode(ed25519.sign(seed, canon))
        return {
            "Content-Type": "application/json",
            "X-MC-Node-Id": node_id,
            "X-MC-Node-Ts": ts,
            "X-MC-Node-Nonce": nonce,
            "X-MC-Node-PubKey": pub_b64,
            "X-MC-Node-Sig": sig,
        }

    b_reg_you = json.dumps({"node_id": "you", "node_name": "You", "endpoints": ["100.1.1.1:7842"], "public_key": pk_you_b64, "admins": ["you"]}).encode()
    b_reg_fr = json.dumps({"node_id": "friend", "node_name": "Friend", "endpoints": ["100.1.1.2:7842"], "public_key": pk_fr_b64}).encode()
    b_acq_fr = json.dumps({"requester_id": "friend", "requester_name": "Friend"}).encode()
    b_stop_fr = json.dumps({"node_id": "friend"}).encode()
    b_sync_fr = json.dumps({"node_id": "friend", "manifest_sha256": "a" * 64, "expected_epoch": 1}).encode()
    b_acq_you = json.dumps({"requester_id": "you", "requester_name": "You"}).encode()
    b_abort_you = json.dumps({"node_id": "you"}).encode()

    tc = json.dumps({
        "b_reg_you": b_reg_you.decode(), "h_reg_you": _sign_hdr("you", sk_you, pk_you_b64, "register-peer", b_reg_you, "n72-1"),
        "b_reg_fr": b_reg_fr.decode(), "h_reg_fr": _sign_hdr("you", sk_you, pk_you_b64, "register-peer", b_reg_fr, "n72-2"),
        "b_acq_fr": b_acq_fr.decode(), "h_acq_fr": _sign_hdr("friend", sk_fr, pk_fr_b64, "acquire", b_acq_fr, "n72-3"),
        "b_stop_fr": b_stop_fr.decode(), "h_stop_fr": _sign_hdr("friend", sk_fr, pk_fr_b64, "mark-stopped", b_stop_fr, "n72-4"),
        "b_sync_fr": b_sync_fr.decode(), "h_sync_fr": _sign_hdr("friend", sk_fr, pk_fr_b64, "mark-synced", b_sync_fr, "n72-5"),
        "b_acq_you1": b_acq_you.decode(), "h_acq_you1": _sign_hdr("you", sk_you, pk_you_b64, "acquire", b_acq_you, "n72-6"),
        "b_acq_you2": b_acq_you.decode(), "h_acq_you2": _sign_hdr("you", sk_you, pk_you_b64, "acquire", b_acq_you, "n72-7"),
        "b_abort_you": b_abort_you.decode(), "h_abort_you": _sign_hdr("you", sk_you, pk_you_b64, "abort-start", b_abort_you, "n72-8"),
        "b_acq_fr2": b_acq_fr.decode(), "h_acq_fr2": _sign_hdr("friend", sk_fr, pk_fr_b64, "acquire", b_acq_fr, "n72-9"),
    })

    js = f"""
import {{ readFileSync }} from "node:fs";
const tc = {tc};
const src = readFileSync("cloudflare_worker/worker.js", "utf8");
const patched = src.replace(/^import\\s+.*from\\s+["']cloudflare:workers["'];\\s*$/m, "class DurableObject {{ constructor(ctx, env) {{ this.ctx = ctx; this.env = env; }} }}");
const {{ ClusterLockDO }} = await import("data:text/javascript;base64," + Buffer.from(patched, "utf8").toString("base64"));
let saved = null;
const seen = new Map();
const fakeCtx = {{
  blockConcurrencyWhile: (fn) => fn(),
  storage: {{ sql: {{ exec: (sql, ...args) => {{
    if (sql.startsWith("SELECT payload")) return {{ toArray: () => saved ? [{{ payload: saved }}] : [] }};
    if (sql.startsWith("INSERT OR REPLACE INTO cluster_state")) saved = args[0];
    if (sql.startsWith("SELECT 1 FROM seen_nonces")) return {{ toArray: () => seen.has(args[0]) ? [{{ 1: 1 }}] : [] }};
    if (sql.startsWith("INSERT INTO seen_nonces")) seen.set(args[0], args[1]);
    return {{ toArray: () => [] }};
  }} }} }}
}};
const doObj = new ClusterLockDO(fakeCtx, {{}});
async function post(action, body, hdrs = {{}}) {{
  const r = await doObj.fetch(new Request("https://do.internal/c1/" + action, {{ method: "POST", body, headers: hdrs }}));
  return {{ status: r.status, data: await r.json() }};
}}
let r;
r = await post("register-peer", tc.b_reg_you, tc.h_reg_you); if (r.status !== 200) throw new Error("reg you: " + JSON.stringify(r));
r = await post("register-peer", tc.b_reg_fr, tc.h_reg_fr); if (r.status !== 200) throw new Error("reg fr: " + JSON.stringify(r));
// Friend hosts and syncs cleanly (epoch 1 -> stopped/synced)
r = await post("acquire", tc.b_acq_fr, tc.h_acq_fr); if (r.status !== 200) throw new Error("acq fr: " + JSON.stringify(r));
r = await post("mark-stopped", tc.b_stop_fr, tc.h_stop_fr); if (r.status !== 200) throw new Error("stop fr: " + JSON.stringify(r));
r = await post("mark-synced", tc.b_sync_fr, tc.h_sync_fr); if (r.status !== 200) throw new Error("sync fr: " + JSON.stringify(r));
// You acquire (running/dirty, pre_start = friend) and then crash
r = await post("acquire", tc.b_acq_you1, tc.h_acq_you1); if (r.status !== 200) throw new Error("acq you1: " + JSON.stringify(r));
if (!r.data.state.pre_start || r.data.state.pre_start.owner_id !== "friend") throw new Error("expected pre_start=friend");
// Reboot & re-acquire as same running owner -> MUST clear pre_start
r = await post("acquire", tc.b_acq_you2, tc.h_acq_you2); if (r.status !== 200) throw new Error("acq you2: " + JSON.stringify(r));
if (r.data.state.pre_start !== null) throw new Error("pre_start MUST be cleared on re-acquire: " + JSON.stringify(r.data.state.pre_start));
// Start fails -> abort-start MUST keep owner=you & sync_state=dirty
r = await post("abort-start", tc.b_abort_you, tc.h_abort_you); if (r.status !== 200) throw new Error("abort you: " + JSON.stringify(r));
if (r.data.state.owner_id !== "you" || r.data.state.sync_state !== "dirty" || r.data.state.mc_state !== "stopped") {{
  throw new Error("abort-start reverted to stale state: " + JSON.stringify(r.data.state));
}}
// Friend acquire MUST fail closed with 409!
r = await post("acquire", tc.b_acq_fr2, tc.h_acq_fr2);
if (r.status !== 409 || !String(r.data.msg || "").includes("unsynced state")) {{
  throw new Error("friend MUST be blocked with 409 dirty, got " + JSON.stringify(r));
}}
console.log("ZBH_072_OK");
"""
    res = subprocess.run([node, "--input-type=module", "-e", js], capture_output=True, text=True, check=False)
    assert res.returncode == 0 and "ZBH_072_OK" in res.stdout, res.stdout + "\n" + res.stderr


def test_zbh_074_to_077_forge_sync_start_restore_eula_and_token(tmp_path: Path, monkeypatch, capsys):
    import argparse
    import platform
    import shutil
    from unittest import mock

    import mc_cli
    from utils import cli_cluster, cli_pairing, sync_manifest
    from utils.server_controller import ServerController

    # ZBH-074: Sync NeoForge folder (no run.sh / run.bat!) -> ServerController.start() launches directly from synced unix_args.txt / win_args.txt
    host_nf = tmp_path / "host_nf"
    friend_nf = tmp_path / "friend_nf"
    args_dir = host_nf / "libraries" / "net" / "neoforged" / "neoforge" / "26.3.0.122"
    args_dir.mkdir(parents=True)
    (args_dir / "unix_args.txt").write_text("-cp libraries/a.jar net.neoforged.fml.startup.Server\n", encoding="utf-8")
    (args_dir / "win_args.txt").write_text("-cp libraries/a.jar net.neoforged.fml.startup.Server\r\n", encoding="utf-8")
    (host_nf / "user_jvm_args.txt").write_text("-Xms1G -Xmx2G\n", encoding="utf-8")
    (host_nf / "eula.txt").write_text("eula=true\n", encoding="utf-8")
    (host_nf / "world").mkdir()
    (host_nf / "world" / "level.dat").write_bytes(b"NF_WORLD")
    # Host also has run.sh locally (excluded from sync)
    (host_nf / "run.sh").write_text("#!/usr/bin/env bash\n# old\n", encoding="utf-8")

    m_nf = sync_manifest.build_manifest(host_nf)
    assert "run.sh" not in m_nf["files"]
    plan_nf = sync_manifest.compute_sync_plan(m_nf, friend_nf)
    tid = "t-zbh-074"
    stage_files = sync_manifest.staging_dir_for(friend_nf, tid) / "files"
    for item in plan_nf["to_download"]:
        rel = sync_manifest.validate_rel_posix(item["path"])
        dest = stage_files / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(host_nf / rel, dest)
    ok_app, msg_app = sync_manifest.apply_staged_sync(friend_nf, tid, m_nf, plan_nf)
    assert ok_app is True, msg_app
    assert not (friend_nf / "run.sh").exists()

    # Even if friend has an OLD local run.sh, direct synced unix_args.txt wins with @user_jvm_args.txt and nogui
    (friend_nf / "run.sh").write_text("#!/usr/bin/env bash\necho OLD_BROKEN_SCRIPT\n", encoding="utf-8")
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    with mock.patch("utils.server_controller.subprocess.Popen") as mock_popen:
        mock_popen.return_value = mock.MagicMock(poll=mock.MagicMock(return_value=None), stdout=iter(()))
        ok_s, msg_s = ServerController().start(friend_nf, "server.jar", "-Xms512M")
        assert ok_s is True, msg_s
        cmd = mock_popen.call_args[0][0]
        assert "@user_jvm_args.txt" in cmd
        assert "@libraries/net/neoforged/neoforge/26.3.0.122/unix_args.txt" in cmd
        assert cmd[-1] == "nogui"
        assert "run.sh" not in cmd

    # Windows uses win_args.txt
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    with mock.patch("utils.server_controller.subprocess.Popen") as mock_popen:
        mock_popen.return_value = mock.MagicMock(poll=mock.MagicMock(return_value=None), stdout=iter(()))
        ok_sw, msg_sw = ServerController().start(friend_nf, "server.jar", "-Xms512M")
        assert ok_sw is True, msg_sw
        cmd_w = mock_popen.call_args[0][0]
        assert "@libraries/net/neoforged/neoforge/26.3.0.122/win_args.txt" in cmd_w and cmd_w[-1] == "nogui"

    # Multiple versions under libraries/ fail closed instead of guessing
    extra_dir = friend_nf / "libraries" / "net" / "neoforged" / "neoforge" / "26.4.0.1"
    extra_dir.mkdir(parents=True)
    (extra_dir / "unix_args.txt").write_text("-cp old\n", encoding="utf-8")
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    ok_multi, msg_multi = ServerController().start(friend_nf, "server.jar", "-Xms512M")
    assert ok_multi is False and "Multiple Forge/NeoForge versions" in msg_multi

    # ZBH-075: Sync does NOT overwrite friend's explicit local eula=false (and post-apply verification succeeds!)
    host_e = tmp_path / "host_eula"
    fr_e = tmp_path / "fr_eula"
    (host_e / "world").mkdir(parents=True)
    (host_e / "world" / "level.dat").write_bytes(b"W_EULA")
    (host_e / "eula.txt").write_text("eula=true\n", encoding="utf-8")
    (fr_e / "world").mkdir(parents=True)
    (fr_e / "world" / "level.dat").write_bytes(b"OLD")
    (fr_e / "eula.txt").write_text("eula=false\n", encoding="utf-8")
    m_e = sync_manifest.build_manifest(host_e)
    plan_e = sync_manifest.compute_sync_plan(m_e, fr_e)
    assert all(x["path"] != "eula.txt" for x in plan_e["to_download"])
    tid_e = "t-zbh-075"
    st_e = sync_manifest.staging_dir_for(fr_e, tid_e) / "files"
    for item in plan_e["to_download"]:
        rel = sync_manifest.validate_rel_posix(item["path"])
        dest = st_e / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(host_e / rel, dest)
    ok_ae, msg_ae = sync_manifest.apply_staged_sync(fr_e, tid_e, m_e, plan_e)
    assert ok_ae is True, msg_ae
    assert (fr_e / "eula.txt").read_text(encoding="utf-8").strip() == "eula=false"
    assert (fr_e / "world" / "level.dat").read_bytes() == b"W_EULA"

    # ZBH-076: Malformed JSON list invite token fails cleanly (no AttributeError)
    rc_tok = cli_pairing.cmd_pair_join({}, argparse.Namespace(token="MCHOST-PAIR-v1:W10=", force=False))
    err_tok = capsys.readouterr().err
    assert rc_tok == 1 and "Invalid pairing token" in err_tok

    # ZBH-077: Same synced owner with missing server_jar (e.g. Forge/NeoForge) MUST NOT trigger full Cloud Restore
    srv_off = tmp_path / "srv_off"
    (srv_off / "world").mkdir(parents=True)
    (srv_off / "world" / "level.dat").write_bytes(b"LOCAL_WORLD")
    (srv_off / "mods").mkdir()
    (srv_off / "mods" / "new_offline_mod.jar").write_bytes(b"MOD")
    pull_called = []
    cfg_off = {
        "enabled": True,
        "cluster_id": "c77",
        "node_id": "me",
        "node_name": "Me",
        "server_dir": str(srv_off),
        "backups_dir": str(tmp_path / "bkp77"),
        "server_jar": "server.jar",  # missing on disk (Forge/NeoForge style)
        "mc_port": 25565,
        "voicechat_port": 0,
        "peers": {},
    }
    monkeypatch.setattr(mc_cli, "inspect_minecraft_runtime", lambda *_a, **_kw: {"running": False, "java_pids": [], "tcp_port_open": False})
    monkeypatch.setattr(mc_cli, "cloud_configured", lambda _c: True)
    monkeypatch.setattr(mc_cli, "load_ownership", lambda _c: {"owner_id": "me", "mc_state": "stopped", "epoch": 5, "last_manifest_sha256": "m" * 64})
    monkeypatch.setattr(mc_cli, "fetch_cloud_state", lambda _c: (True, "OK", {"owner_id": "me", "owner_name": "Me", "mc_state": "stopped", "sync_state": "synced", "epoch": 5, "manifest_sha256": "m" * 64}))
    monkeypatch.setattr(mc_cli, "pull_server_from_cloud", lambda *_a, **_kw: (pull_called.append(True) or (True, "pulled")))
    monkeypatch.setattr(mc_cli, "acquire_cloud_lock", lambda *_a, **_kw: (True, "OK", {"owner_id": "me", "mc_state": "running", "epoch": 6}))
    monkeypatch.setattr(mc_cli, "save_ownership", lambda *_a, **_kw: None)
    monkeypatch.setattr(mc_cli, "evaluate_local_start_safety", lambda *_a, **_kw: {"can_start": True})
    monkeypatch.setattr(mc_cli, "cluster_mutex", lambda **_kw: mock.MagicMock(__enter__=lambda s: None, __exit__=lambda s, *a: False))
    rc_off = cli_cluster.cmd_pre_start(cfg_off)
    assert rc_off == 0
    assert pull_called == [], "Full Cloud Restore must NOT run when world dir exists even if server_jar is missing!"
    assert (srv_off / "mods" / "new_offline_mod.jar").read_bytes() == b"MOD"


def test_zbh_078_to_081_worker_uninit_jar_pins_and_admin_leave(tmp_path: Path, monkeypatch):
    import json
    import platform
    import shutil
    import time
    from unittest import mock

    import mc_cli
    from utils import cli_pairing, cloud_sync
    from utils.server_controller import ServerController

    # ZBH-079: Existing explicit server_jar (e.g. paper.jar) beats leftover Forge/NeoForge libraries/ args
    srv_p = tmp_path / "paper_over_nf"
    nf_dir = srv_p / "libraries" / "net" / "neoforged" / "neoforge" / "26.3.0.122"
    nf_dir.mkdir(parents=True)
    (nf_dir / "unix_args.txt").write_text("-cp old\n", encoding="utf-8")
    (srv_p / "eula.txt").write_text("eula=true\n", encoding="utf-8")
    (srv_p / "paper.jar").write_bytes(b"PAPER")
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    with mock.patch("utils.server_controller.subprocess.Popen") as mock_popen:
        mock_popen.return_value = mock.MagicMock(poll=mock.MagicMock(return_value=None), stdout=iter(()))
        ok_p, msg_p = ServerController().start(srv_p, "paper.jar", "-Xms512M")
        assert ok_p is True, msg_p
        cmd_p = mock_popen.call_args[0][0]
        assert "-jar" in cmd_p and "paper.jar" in cmd_p and not any("unix_args.txt" in x for x in cmd_p)

    # ZBH-080: Pinned manifests do NOT consume keep_n recent retention slots in cleanup_cloud_storage
    active_sha = "a" * 64
    pinned_shas = [f"{i}" * 64 for i in range(1, 6)]  # 5 pinned older manifests
    recent_sha = "f" * 64  # newest unpinned snapshot (must survive!)
    older_unpinned_sha = "e" * 64  # older unpinned snapshot (keep_n=2 keeps active + recent)
    blobs = {
        f"manifests/{active_sha}.json": {"last_modified_ts": 500.0},
        f"manifests/{recent_sha}.json": {"last_modified_ts": 600.0},
        f"manifests/{older_unpinned_sha}.json": {"last_modified_ts": 400.0},
    }
    for idx, psha in enumerate(pinned_shas, 1):
        blobs[f"manifests/{psha}.json"] = {"last_modified_ts": float(idx)}
    deleted_blobs: list[str] = []
    cfg_cl = {
        "enabled": True,
        "cluster_id": "cl80",
        "node_id": "owner",
        "cluster_secret": "s" * 32,
        "cloud_coordinator_url": "https://w.example",
        "cloud_auth_mode": "legacy",
        "cloud_blob_sas_url": "https://acct.blob.core.windows.net/c?sv=2026-04-06&sig=fake",
        "server_dir": str(tmp_path / "srv80"),
        "backups_dir": str(tmp_path / "bkp80"),
    }
    monkeypatch.setattr(cloud_sync, "fetch_cloud_state", lambda _c: (True, "OK", {
        "owner_id": "owner",
        "mc_state": "stopped",
        "sync_state": "synced",
        "manifest_sha256": active_sha,
        "trusted_manifests": pinned_shas,
        "epoch": 9,
    }))
    monkeypatch.setattr(cloud_sync, "reserve_cloud_start", lambda *_a, **_kw: (True, "OK", {"epoch": 9}))
    monkeypatch.setattr(cloud_sync, "release_cloud_reservation", lambda *_a, **_kw: (True, "OK", {}))
    monkeypatch.setattr(cloud_sync, "_list_container_blobs", lambda *_a, **_kw: dict(blobs))
    monkeypatch.setattr(cloud_sync, "_delete_blob", lambda _sas, bname, **_kw: deleted_blobs.append(bname))

    valid_manifests = {}
    for bkey in blobs:
        sha_k = bkey.split("/", 1)[1][:-5]
        valid_manifests[bkey] = {
            "files": {"world/level.dat": {"sha256": sha_k, "size": 1}},
            "empty_dirs": [],
            "digest_version": 2,
            "manifest_sha256": sha_k,
        }

    class _FakeResp:
        def __init__(self, payload):
            self.status_code = 200
            self._payload = payload

        def json(self):
            return self._payload

    class _FakeSess:
        def get(self, url, *_a, **_kw):
            for bkey, pl in valid_manifests.items():
                if bkey in str(url):
                    return _FakeResp(pl)
            return _FakeResp({"files": {}, "empty_dirs": []})

    monkeypatch.setattr(cloud_sync, "verify_manifest_digest", lambda _m: True)
    monkeypatch.setattr(cloud_sync, "_http_session", lambda: _FakeSess())
    ok_cl, msg_cl, _ = cloud_sync.cleanup_cloud_storage(
        cfg_cl,
        keep_manifests=2,
        dry_run=False,
        admin_sas_url=cfg_cl["cloud_blob_sas_url"],
    )
    assert ok_cl is True, msg_cl
    assert f"manifests/{recent_sha}.json" not in deleted_blobs, f"recent unpinned manifest wrongly deleted: {deleted_blobs}"
    assert f"manifests/{older_unpinned_sha}.json" in deleted_blobs

    # ZBH-081: cmd_peer_remove removes target from admins and member_permissions
    saved_rm: list[dict] = []
    cfg_rm = {
        "enabled": True,
        "cluster_id": "c81",
        "node_id": "owner",
        "node_name": "Owner",
        "cluster_owner": "owner",
        "admins": ["owner", "bob"],
        "member_permissions": {"bob": {"can_kick": True}},
        "peers": {"bob": {"name": "Bob", "endpoints": ["100.1.1.2:7842"]}},
        "server_dir": str(tmp_path / "srv81"),
        "backups_dir": str(tmp_path / "bkp81"),
    }
    monkeypatch.setattr(mc_cli, "cloud_configured", lambda _c: False)
    monkeypatch.setattr(mc_cli, "ensure_node_keypair", lambda: (b"\x01" * 32, b"\x02" * 32, "PUB"))
    monkeypatch.setattr(mc_cli, "save_cluster_config", lambda c: saved_rm.append(dict(c)) or dict(c))
    assert cli_pairing.cmd_peer_remove(dict(cfg_rm), "bob") == 0
    assert "bob" not in saved_rm[-1]["peers"]
    assert "bob" not in saved_rm[-1]["admins"]
    assert "bob" not in saved_rm[-1]["member_permissions"]

    # ZBH-078: worker.js uninitialized cluster crash + re-acquire + abort-start keeps owner dirty (Bob gets 409)
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    sk_a, pk_a = ed25519.generate_keypair()
    sk_b, pk_b = ed25519.generate_keypair()
    pk_a_b64 = ed25519.b64u_encode(pk_a)
    pk_b_b64 = ed25519.b64u_encode(pk_b)

    def _sign_hdr(node_id: str, seed: bytes, pub_b64: str, action: str, body_bytes: bytes, nonce: str) -> dict[str, str]:
        ts = str(int(time.time()))
        bhash = hashlib.sha256(body_bytes).hexdigest()
        canon = f"{ts}\n{nonce}\n{node_id}\nPOST\n{action}\n{bhash}".encode("utf-8")
        sig = ed25519.b64u_encode(ed25519.sign(seed, canon))
        return {
            "Content-Type": "application/json",
            "X-MC-Node-Id": node_id,
            "X-MC-Node-Ts": ts,
            "X-MC-Node-Nonce": nonce,
            "X-MC-Node-PubKey": pub_b64,
            "X-MC-Node-Sig": sig,
        }

    b_reg_a = json.dumps({"node_id": "alice", "node_name": "Alice", "endpoints": ["100.1.1.1:7842"], "public_key": pk_a_b64, "admins": ["alice"]}).encode()
    b_reg_b = json.dumps({"node_id": "bob", "node_name": "Bob", "endpoints": ["100.1.1.2:7842"], "public_key": pk_b_b64}).encode()
    b_acq_a = json.dumps({"requester_id": "alice", "requester_name": "Alice"}).encode()
    b_abort_a = json.dumps({"node_id": "alice"}).encode()
    b_acq_b = json.dumps({"requester_id": "bob", "requester_name": "Bob"}).encode()

    tc = json.dumps({
        "b_reg_a": b_reg_a.decode(), "h_reg_a": _sign_hdr("alice", sk_a, pk_a_b64, "register-peer", b_reg_a, "n78-1"),
        "b_reg_b": b_reg_b.decode(), "h_reg_b": _sign_hdr("alice", sk_a, pk_a_b64, "register-peer", b_reg_b, "n78-2"),
        "b_acq_a1": b_acq_a.decode(), "h_acq_a1": _sign_hdr("alice", sk_a, pk_a_b64, "acquire", b_acq_a, "n78-3"),
        "b_acq_a2": b_acq_a.decode(), "h_acq_a2": _sign_hdr("alice", sk_a, pk_a_b64, "acquire", b_acq_a, "n78-4"),
        "b_abort_a": b_abort_a.decode(), "h_abort_a": _sign_hdr("alice", sk_a, pk_a_b64, "abort-start", b_abort_a, "n78-5"),
        "b_acq_b": b_acq_b.decode(), "h_acq_b": _sign_hdr("bob", sk_b, pk_b_b64, "acquire", b_acq_b, "n78-6"),
    })
    js = f"""
import {{ readFileSync }} from "node:fs";
const tc = {tc};
const src = readFileSync("cloudflare_worker/worker.js", "utf8");
const patched = src.replace(/^import\\s+.*from\\s+["']cloudflare:workers["'];\\s*$/m, "class DurableObject {{ constructor(ctx, env) {{ this.ctx = ctx; this.env = env; }} }}");
const {{ ClusterLockDO }} = await import("data:text/javascript;base64," + Buffer.from(patched, "utf8").toString("base64"));
let saved = null;
const seen = new Map();
const fakeCtx = {{
  blockConcurrencyWhile: (fn) => fn(),
  storage: {{ sql: {{ exec: (sql, ...args) => {{
    if (sql.startsWith("SELECT payload")) return {{ toArray: () => saved ? [{{ payload: saved }}] : [] }};
    if (sql.startsWith("INSERT OR REPLACE INTO cluster_state")) saved = args[0];
    if (sql.startsWith("SELECT 1 FROM seen_nonces")) return {{ toArray: () => seen.has(args[0]) ? [{{ 1: 1 }}] : [] }};
    if (sql.startsWith("INSERT INTO seen_nonces")) seen.set(args[0], args[1]);
    return {{ toArray: () => [] }};
  }} }} }}
}};
const doObj = new ClusterLockDO(fakeCtx, {{}});
async function post(action, body, hdrs = {{}}) {{
  const r = await doObj.fetch(new Request("https://do.internal/c1/" + action, {{ method: "POST", body, headers: hdrs }}));
  return {{ status: r.status, data: await r.json() }};
}}
let r;
r = await post("register-peer", tc.b_reg_a, tc.h_reg_a); if (r.status !== 200) throw new Error("reg a");
r = await post("register-peer", tc.b_reg_b, tc.h_reg_b); if (r.status !== 200) throw new Error("reg b");
// Alice starts brand-new cluster (no manifest_sha256 yet!) and crashes
r = await post("acquire", tc.b_acq_a1, tc.h_acq_a1); if (r.status !== 200) throw new Error("acq a1");
// Alice reboots, re-acquires as same running owner, and start fails -> abort-start
r = await post("acquire", tc.b_acq_a2, tc.h_acq_a2); if (r.status !== 200) throw new Error("acq a2");
r = await post("abort-start", tc.b_abort_a, tc.h_abort_a); if (r.status !== 200) throw new Error("abort a");
if (r.data.state.owner_id !== "alice" || r.data.state.sync_state !== "dirty") {{
  throw new Error("ZBH-078 owner cleared on abort-start: " + JSON.stringify(r.data.state));
}}
// Bob MUST be blocked with 409!
r = await post("acquire", tc.b_acq_b, tc.h_acq_b);
if (r.status !== 409) throw new Error("ZBH-078 expected Bob 409, got " + JSON.stringify(r));
console.log("ZBH_078_OK");
"""
    res = subprocess.run([node, "--input-type=module", "-e", js], capture_output=True, text=True, check=False)
    assert res.returncode == 0 and "ZBH_078_OK" in res.stdout, res.stdout + "\n" + res.stderr


def test_zbh_082_to_095_extreme_qa_wave(tmp_path: Path, monkeypatch):
    """Regression tests for Wave 1 Extreme QA findings (ZBH-082 through ZBH-095)."""
    import hashlib
    import inspect
    import json
    import shutil
    import subprocess
    import time
    from pathlib import Path
    from types import SimpleNamespace
    import mc_cli
    import setup_wizard
    from utils import (
        cli_cluster,
        cli_lifecycle,
        cli_pairing,
        cloud_sync,
        cluster_api,
        cluster_state,
        ed25519,
        handover,
        providers_win,
        s3_client,
        tui,
        wake_proxy,
    )

    # ZBH-082: abort_stuck_handover calls fetch_cloud_state(cfg) without invalid timeout kwarg
    state_dir_82 = tmp_path / "state82"
    state_dir_82.mkdir()
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(state_dir_82))
    cfg_82 = {
        "enabled": True,
        "cluster_id": "c82",
        "node_id": "host-a",
        "node_name": "Host A",
        "server_dir": str(tmp_path / "srv82"),
        "backups_dir": str(tmp_path / "bkp82"),
        "cloud_coordinator_url": "https://worker.example.com",
        "cloud_blob_sas_url": "https://acct.blob.core.windows.net/mc?sv=2023-11-03",
        "cluster_secret": "s" * 32,
        "peers": {},
    }
    cluster_state.save_cluster_config(cfg_82)
    cluster_state.save_ownership({
        "cluster_id": "c82",
        "epoch": 2,
        "owner_id": "host-a",
        "owner_name": "Host A",
        "mc_state": "stopped",
        "transfer_state": "preparing",
        "pending_new_owner": "",
    })
    called_82 = []
    def _fake_fetch_82(c):
        called_82.append(True)
        return True, "OK", {"owner_id": "host-a", "epoch": 2, "mc_state": "stopped", "sync_state": "synced"}
    monkeypatch.setattr(cloud_sync, "fetch_cloud_state", _fake_fetch_82)
    ok_82, msg_82, own_82 = handover.abort_stuck_handover(cfg_82)
    assert ok_82 is True and called_82 == [True], (ok_82, msg_82)
    assert own_82["transfer_state"] == "idle"

    # ZBH-083: Wake-on-Join & Idle Auto-Off spawn with MC_CLUSTER_STATE_DIR and clear MC_SERVER_PROFILE
    captured_envs: list[dict] = []
    class _FakePopen:
        def __init__(self, cmd, **kwargs):
            captured_envs.append(dict(kwargs.get("env") or {}))
            self.pid = 12345
    with monkeypatch.context() as mp:
        mp.setenv("MC_SERVER_PROFILE", "wrong-prof")
        mp.setenv("MC_BASE_STATE_DIR", str(tmp_path / "base83"))
        mp.setenv("MC_AGENT_PINNED_PROFILE", "wrong-pinned")
        expected_83 = str(cluster_state.get_cluster_state_dir().resolve())
        mp.setattr(wake_proxy.subprocess, "Popen", _FakePopen)
        ok_ws, _ = wake_proxy._default_spawn_wake_start({"profile_name": "p83"}, "crossplay")
        ok_is, _ = wake_proxy._default_spawn_idle_stop({"profile_name": "p83"})
    assert ok_ws and ok_is and len(captured_envs) == 2
    for env_d in captured_envs:
        assert (env_d.get("MC_CLUSTER_STATE_DIR") == expected_83) or (
            env_d.get("MC_BASE_STATE_DIR") and env_d.get("MC_SERVER_PROFILE") == "wrong-prof"
        )
        assert "MC_AGENT_PINNED_PROFILE" not in env_d

    # ZBH-084: P2P peer-leave preserves member_permissions on self-leave & requires pinned Ed25519
    import io
    state_dir_84 = tmp_path / "state84"
    state_dir_84.mkdir()
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(state_dir_84))
    sk_bob, pk_bob = ed25519.generate_keypair()
    pk_bob_b64 = ed25519.b64u_encode(pk_bob)
    sec_84 = "s" * 40
    cfg_84 = {
        "enabled": True,
        "cluster_id": "c84",
        "node_id": "owner",
        "node_name": "Owner",
        "cluster_secret": sec_84,
        "cluster_owner": "owner",
        "admins": ["owner"],
        "member_permissions": {"bob": {"can_host": False}},
        "peers": {"bob": {"name": "Bob", "endpoints": ["100.1.1.2:7842"], "public_key": pk_bob_b64}},
        "server_dir": str(tmp_path / "srv84"),
        "backups_dir": str(tmp_path / "bkp84"),
    }
    cluster_state.save_cluster_config(cfg_84)
    sent_84: list[tuple[int, dict]] = []
    monkeypatch.setattr(cluster_api, "_send_json", lambda _h, obj, code=200: sent_84.append((code, obj)))
    # 1) Unpinned member must be rejected when cluster roles are active
    body_carol = json.dumps({"node_id": "carol"}).encode("utf-8")
    hdr_carol = cluster_state.sign_cluster_headers(sec_84, "POST", "/v1/cluster/peer-leave", body_carol, sender_id="carol")
    hdr_carol["Content-Length"] = str(len(body_carol))
    h_unpinned = SimpleNamespace(headers=hdr_carol, rfile=io.BytesIO(body_carol))
    cluster_api.handle_cluster_post(h_unpinned, "/v1/cluster/peer-leave", None)
    assert sent_84[-1][0] == 403, sent_84[-1]
    # 2) Valid signed self-leave by bob preserves member_permissions["bob"]
    body_84 = json.dumps({"node_id": "bob"}).encode("utf-8")
    hdr_bob = cluster_state.sign_cluster_headers(sec_84, "POST", "/v1/cluster/peer-leave", body_84, sender_id="bob", ed25519_seed=sk_bob)
    hdr_bob["Content-Length"] = str(len(body_84))
    h_bob = SimpleNamespace(headers=hdr_bob, rfile=io.BytesIO(body_84))
    cluster_api.handle_cluster_post(h_bob, "/v1/cluster/peer-leave", None)
    assert sent_84[-1][0] == 200 and sent_84[-1][1]["ok"] is True, sent_84[-1]
    after_84 = cluster_state.load_cluster_config()
    assert "bob" not in after_84["peers"]
    assert after_84["member_permissions"].get("bob", {}).get("can_host") is False

    # ZBH-085 & ZBH-094 (worker.js): commit-transfer rejects empty manifest_sha256 grant; transfer-owner rejects revoked; register-peer keeps admins when owner set
    node = shutil.which("node")
    if node:
        sk_a, pk_a = ed25519.generate_keypair()
        sk_b, pk_b = ed25519.generate_keypair()
        pk_a_b64 = ed25519.b64u_encode(pk_a)
        pk_b_b64 = ed25519.b64u_encode(pk_b)

        def _sh(nid: str, seed: bytes, pub: str, action: str, bbytes: bytes, nonce: str) -> dict[str, str]:
            ts = str(int(time.time()))
            bh = hashlib.sha256(bbytes).hexdigest()
            canon = f"{ts}\n{nonce}\n{nid}\nPOST\n{action}\n{bh}".encode("utf-8")
            return {
                "Content-Type": "application/json",
                "X-MC-Node-Id": nid,
                "X-MC-Node-Ts": ts,
                "X-MC-Node-Nonce": nonce,
                "X-MC-Node-PubKey": pub,
                "X-MC-Node-Sig": ed25519.b64u_encode(ed25519.sign(seed, canon)),
            }

        tg_empty = ed25519.sign_transfer_grant(
            sk_a, cluster_id="c85", from_owner_id="alice", to_owner_id="bob", manifest_sha256="", transfer_id="tid-85"
        )
        m_hex = "a" * 64
        b_reg_a = json.dumps({"node_id": "alice", "node_name": "Alice", "endpoints": ["100.1.1.1:7842"], "public_key": pk_a_b64, "admins": ["alice"]}).encode()
        b_reg_b = json.dumps({"node_id": "bob", "node_name": "Bob", "endpoints": ["100.1.1.2:7842"], "public_key": pk_b_b64}).encode()
        b_acq_a = json.dumps({"requester_id": "alice", "requester_name": "Alice"}).encode()
        b_stop_a = json.dumps({"node_id": "alice"}).encode()
        b_ct_b = json.dumps({"new_owner_id": "bob", "new_owner_name": "Bob", "manifest_sha256": m_hex, "transfer_grant": tg_empty}).encode()
        b_kick_b = json.dumps({"node_id": "bob", "requester_id": "alice"}).encode()
        b_to_b = json.dumps({"requester_id": "alice", "new_owner": "bob"}).encode()
        tc = json.dumps({
            "b_reg_a": b_reg_a.decode(), "h_reg_a": _sh("alice", sk_a, pk_a_b64, "register-peer", b_reg_a, "n85-1"),
            "b_reg_b": b_reg_b.decode(), "h_reg_b": _sh("alice", sk_a, pk_a_b64, "register-peer", b_reg_b, "n85-2"),
            "b_acq_a": b_acq_a.decode(), "h_acq_a": _sh("alice", sk_a, pk_a_b64, "acquire", b_acq_a, "n85-3"),
            "b_stop_a": b_stop_a.decode(), "h_stop_a": _sh("alice", sk_a, pk_a_b64, "mark-stopped", b_stop_a, "n85-4"),
            "b_ct_b": b_ct_b.decode(), "h_ct_b": _sh("bob", sk_b, pk_b_b64, "commit-transfer", b_ct_b, "n85-5"),
            "b_kick_b": b_kick_b.decode(), "h_kick_b": _sh("alice", sk_a, pk_a_b64, "remove-peer", b_kick_b, "n85-6"),
            "b_to_b": b_to_b.decode(), "h_to_b": _sh("alice", sk_a, pk_a_b64, "transfer-owner", b_to_b, "n85-7"),
        })
        js = f"""
import {{ readFileSync }} from "node:fs";
const tc = {tc};
const src = readFileSync("cloudflare_worker/worker.js", "utf8");
const patched = src.replace(/^import\\s+.*from\\s+["']cloudflare:workers["'];\\s*$/m, "class DurableObject {{ constructor(ctx, env) {{ this.ctx = ctx; this.env = env; }} }}");
const {{ ClusterLockDO }} = await import("data:text/javascript;base64," + Buffer.from(patched, "utf8").toString("base64"));
let saved = null;
const seen = new Map();
const fakeCtx = {{
  blockConcurrencyWhile: (fn) => fn(),
  storage: {{ sql: {{ exec: (sql, ...args) => {{
    if (sql.startsWith("SELECT payload")) return {{ toArray: () => saved ? [{{ payload: saved }}] : [] }};
    if (sql.startsWith("INSERT OR REPLACE INTO cluster_state")) saved = args[0];
    if (sql.startsWith("SELECT 1 FROM seen_nonces")) return {{ toArray: () => seen.has(args[0]) ? [{{ 1: 1 }}] : [] }};
    if (sql.startsWith("INSERT INTO seen_nonces")) seen.set(args[0], args[1]);
    return {{ toArray: () => [] }};
  }} }} }}
}};
const doObj = new ClusterLockDO(fakeCtx, {{}});
async function post(action, body, hdrs = {{}}) {{
  const r = await doObj.fetch(new Request("https://do.internal/c85/" + action, {{ method: "POST", body, headers: hdrs }}));
  return {{ status: r.status, data: await r.json() }};
}}
let r;
r = await post("register-peer", tc.b_reg_a, tc.h_reg_a); if (r.status !== 200) throw new Error("reg a");
r = await post("register-peer", tc.b_reg_b, tc.h_reg_b); if (r.status !== 200) throw new Error("reg b");
r = await post("acquire", tc.b_acq_a, tc.h_acq_a); if (r.status !== 200) throw new Error("acq a");
r = await post("mark-stopped", tc.b_stop_a, tc.h_stop_a); if (r.status !== 200) throw new Error("stop a");
r = await post("commit-transfer", tc.b_ct_b, tc.h_ct_b);
if (r.status !== 403 || !(String(r.data.msg).includes("mismatch") || String(r.data.msg).includes("Invalid or missing"))) throw new Error("ZBH-085 expected 403, got " + JSON.stringify(r));
r = await post("remove-peer", tc.b_kick_b, tc.h_kick_b); if (r.status !== 200) throw new Error("kick b");
r = await post("transfer-owner", tc.b_to_b, tc.h_to_b);
if (r.status !== 403 || !String(r.data.msg).includes("revoked")) throw new Error("ZBH-094 expected 403 revoked, got " + JSON.stringify(r));
console.log("ZBH_085_094_OK");
"""
        res = subprocess.run([node, "--input-type=module", "-e", js], capture_output=True, text=True, check=False)
        assert res.returncode == 0 and "ZBH_085_094_OK" in res.stdout, res.stdout + "\n" + res.stderr

    # ZBH-086 & ZBH-087 & ZBH-089 & ZBH-095: script integrity & encoding checks
    ps1_bytes = Path("windows/install-windows.ps1").read_bytes()
    assert ps1_bytes.startswith(b"\xef\xbb\xbf") and b"\r\n" in ps1_bytes
    ps1_txt = ps1_bytes.decode("utf-8-sig")
    assert "function Write-Err(" in ps1_txt
    assert "$localPlayitTmp" in ps1_txt

    cmd_bytes = Path("windows/passmyworld-launch.cmd").read_bytes()
    assert b"\r\n" in cmd_bytes and b"\n" not in cmd_bytes.replace(b"\r\n", b"")
    cmd_txt = cmd_bytes.decode("utf-8")
    assert 'tokens=3" %%V in' in cmd_txt and 'delims=\\""' not in cmd_txt

    up_bat = Path("update.bat").read_bytes().decode("utf-8")
    assert up_bat.index("Invalid branch name:") < up_bat.index("git -C $scriptDir pull")
    assert "git -C $scriptDir pull --ff-only -- origin $branch" in up_bat
    assert "Join-Path $repoNew $_.Name" in up_bat
    assert "IndexOf('mc_agent.py'" in up_bat

    up_sh = Path("update.sh").read_text(encoding="utf-8")
    assert "Invalid branch name:" in up_sh
    assert "pull --ff-only -- origin" in up_sh
    assert "trap 'exit 130' INT" in up_sh
    assert "passmyworld-launch.sh" in up_sh.split("cleanup()")[1].split("trap cleanup EXIT")[0]

    inst_sh = Path("linux/install-linux.sh").read_text(encoding="utf-8")
    assert 'REPO_SD_ESC="${REPO_SD_ESC//$/\\$\\$}"' in inst_sh
    assert 'WorkingDirectory=$REPO_WD_ESC' in inst_sh

    # ZBH-088: setup_wizard rejects 0G/0M/0K RAM, invalid --role, and preserves migrated active_profile.txt
    assert setup_wizard._validate_ram_spec("0G") == ""
    assert setup_wizard._validate_ram_spec("0M") == ""
    assert setup_wizard._validate_ram_spec("0K") == ""
    assert setup_wizard._validate_ram_spec("4G") == "4G"
    assert setup_wizard._run_setup_wizard_impl(role="banana", non_interactive=True) == 1

    base_88 = tmp_path / "base88"
    base_88.mkdir()
    monkeypatch.delenv("MC_CLUSTER_STATE_DIR", raising=False)
    monkeypatch.setenv("MC_BASE_STATE_DIR", str(base_88))
    monkeypatch.delenv("MC_SERVER_PROFILE", raising=False)
    (base_88 / "cluster_config.json").write_text(json.dumps({
        "enabled": True, "cluster_id": "legacy-smp", "node_id": "a", "node_name": "A"
    }), encoding="utf-8")
    assert setup_wizard.run_setup_wizard(role="join", invite_token="INVALID", profile="second", non_interactive=True) == 1
    assert cluster_state.get_active_profile_name() == "legacy-smp"

    # ZBH-090: cmd_win_on finally does not call release_cloud_reservation unconditionally
    assert "release_cloud_reservation" not in inspect.getsource(cli_lifecycle.cmd_win_on).split("finally:")[-1]
    assert "_rollback_failed_cloud_start" in inspect.getsource(cli_cluster.cmd_pre_start)

    # ZBH-091: _sync_peers_from_cloud_state merges revoked_peers and prunes peers/admins
    st_91 = tmp_path / "state91"
    st_91.mkdir()
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(st_91))
    monkeypatch.delenv("MC_BASE_STATE_DIR", raising=False)
    cfg_91 = {
        "enabled": True,
        "cluster_id": "c91",
        "node_id": "owner",
        "cluster_owner": "owner",
        "admins": ["owner", "mallory"],
        "peers": {"mallory": {"name": "Mallory", "endpoints": ["100.1.1.9:7842"]}},
        "revoked_peers": [],
    }
    cluster_state.save_cluster_config(cfg_91)
    cloud_sync._sync_peers_from_cloud_state(cfg_91, {"revoked_peers": ["mallory"]})
    disk_91 = cluster_state.load_cluster_config()
    assert "mallory" in disk_91["revoked_peers"]
    assert "mallory" not in disk_91["peers"]
    assert "mallory" not in disk_91["admins"]

    # ZBH-092: voicechat_port: 0 respected as disabled
    pm = providers_win.WindowsProviderManager()
    monkeypatch.setattr(providers_win, "collect_tailscale_info", lambda: {"ipv4": "100.64.0.1"})
    monkeypatch.setattr(providers_win, "is_port_listening_tcp", lambda *a, **k: False)
    monkeypatch.setattr(providers_win, "is_port_listening_udp", lambda p: (_ for _ in ()).throw(AssertionError(f"should not probe UDP {p}")))
    snap = pm.status_snapshot({"mc_port": 25565, "voicechat_port": 0})
    assert snap["ports"]["udp_voicechat"] == 0 and snap["ports"]["udp_listening"] is False

    # ZBH-093: merge_remote_peers uses _safe_int on malformed port
    cfg_93 = {"node_id": "owner", "agent_port": 7842, "peers": {}}
    assert cluster_state._apply_peer_merge(cfg_93, {"bob": {"name": "Bob", "port": "bad-port", "endpoints": ["100.1.1.2"]}}) is True
    assert cfg_93["peers"]["bob"]["port"] == 7842

    # ZBH-094: s3_client sets allow_redirects=False on every sess.* call & cmd_owner rejects unpinned target
    s3_src = inspect.getsource(s3_client)
    assert s3_src.count("allow_redirects=False") >= 8
    cfg_94 = {
        "enabled": True, "cluster_id": "c94", "node_id": "owner", "cluster_owner": "owner",
        "admins": ["owner"], "peers": {"bob": {"name": "Bob", "endpoints": ["100.1.1.2:7842"]}},
    }
    monkeypatch.setattr(mc_cli, "cloud_configured", lambda _c: False)
    assert cli_pairing.cmd_owner(cfg_94, ["transfer", "bob"]) == 1


def test_phase22_remediation_suite(tmp_path: Path, monkeypatch):
    """Phase 22 regression tests for ZBH-015/018/019/022/024/025/026/028/033/035/036/037 + Wave 1 gaps."""
    import hashlib
    import inspect
    import io
    import json
    import shutil
    import subprocess
    import time
    import zipfile
    from pathlib import Path
    from types import SimpleNamespace
    import mc_agent
    import mc_cli
    from utils import (
        backup_manager,
        cloud_sync,
        cluster_api,
        cluster_state,
        ed25519,
        handover,
        process_guard,
        sync_manifest,
    )

    # ZBH-018: cluster-bound v2 signing headers & capability cache
    sk, pk = ed25519.generate_keypair()
    pk_b64 = ed25519.b64u_encode(pk)
    h_v2 = cluster_state.sign_worker_headers("alice", "acquire", b"{}", ed25519_seed=sk, cluster_id="cluster-a", sig_version=2)
    assert h_v2.get("X-MC-Ed-Sig-Ver") == "2"
    canon_v2 = f"{h_v2['X-MC-Node-Ts']}\n{h_v2['X-MC-Node-Nonce']}\ncluster-a\nalice\nPOST\nacquire\n{hashlib.sha256(b'{}').hexdigest()}".encode()
    assert ed25519.verify(pk, canon_v2, ed25519.b64u_decode(h_v2["X-MC-Node-Sig"]))
    with pytest.raises(ValueError):
        cluster_state.sign_worker_headers("alice", "acquire", b"{}", ed25519_seed=sk, cluster_id="", sig_version=2)

    # ZBH-019: _presign_list_objects skips keys outside scoped prefix
    xml_mixed = (
        b"<ListBucketResult><IsTruncated>false</IsTruncated>"
        b"<Contents><Key>c1/objects/good</Key><Size>1</Size></Contents>"
        b"<Contents><Key>c2/objects/evil</Key><Size>1</Size></Contents>"
        b"</ListBucketResult>"
    )
    monkeypatch.setattr(cloud_sync, "request_presigned_urls", lambda *_a, **_k: {
        "storage_type": "s3", "prefix": "c1", "urls": [{"url": "https://s3.invalid/list"}]
    })
    class _ListSess:
        def get(self, _u, headers=None, timeout=None, **kw):
            assert kw.get("allow_redirects") is False
            return SimpleNamespace(status_code=200, content=xml_mixed, text="")
    monkeypatch.setattr(cloud_sync, "_http_session", lambda: _ListSess())
    _, listed = cloud_sync._presign_list_objects({"cluster_id": "c1"}, "objects/")
    assert "objects/good" in listed and not any("evil" in k for k in listed), listed

    # ZBH-083: Wake-on-Join & Idle Auto-Off isolate profile env cleanly
    b83 = tmp_path / "base83"
    b83.mkdir()
    (b83 / "active_profile.txt").write_text("other-prof\n", encoding="utf-8")
    p83 = b83 / "profiles" / "p83"
    p83.mkdir(parents=True)
    with monkeypatch.context() as mp:
        mp.setenv("MC_BASE_STATE_DIR", str(b83))
        mp.setenv("MC_SERVER_PROFILE", "p83")
        mp.delenv("MC_CLUSTER_STATE_DIR", raising=False)
        assert cluster_state.get_cluster_state_dir().resolve() == p83.resolve()

    # ZBH-091: remote revoked_peers is authoritative (re-invited member un-revoked locally)
    st91 = tmp_path / "st91"
    st91.mkdir()
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(st91))
    cfg91 = {
        "enabled": True, "cluster_id": "c91", "node_id": "owner",
        "cluster_owner": "owner", "admins": ["owner"], "peers": {},
        "revoked_peers": ["bob"], "member_permissions": {"bob": {"can_host": False}},
    }
    cluster_state.save_cluster_config(cfg91)
    cloud_sync._sync_peers_from_cloud_state(cfg91, {"revoked_peers": [], "peers": {"bob": {"name": "Bob", "endpoints": ["100.1.1.2:7842"]}}})
    after91 = cluster_state.load_cluster_config()
    assert after91["revoked_peers"] == [] and "bob" in after91["peers"]

    # ZBH-094: cloud_sync.py passes allow_redirects=False on all direct sess.* calls
    cs_src = inspect.getsource(cloud_sync)
    assert cs_src.count("allow_redirects=False") >= 14

    # ZBH-015: AgentHTTPServer shuts down cleanly & rejects new requests after shutdown begins
    srv_obj = object.__new__(mc_agent.AgentHTTPServer)
    srv_obj._inflight_lock = __import__("threading").Lock()
    srv_obj._inflight_count = 0
    srv_obj._inflight_idle = __import__("threading").Event()
    srv_obj._inflight_idle.set()
    srv_obj.stop_evt = __import__("threading").Event()
    srv_obj.shutting_down = __import__("threading").Event()
    assert srv_obj.begin_request() is True
    srv_obj.end_request()
    srv_obj.shutting_down.set()
    assert srv_obj.begin_request() is False

    # ZBH-033: read_runner_pid rejects symlinked .mc-runner.pid
    srv33 = tmp_path / "srv33"
    srv33.mkdir()
    real_pid = tmp_path / "real_pid.txt"
    real_pid.write_text("12345\n", encoding="utf-8")
    (srv33 / ".mc-runner.pid").symlink_to(real_pid)
    assert process_guard.read_runner_pid(srv33) is None

    # ZBH-035: _validate_dir_rel_posix always rejects backslash; apply_staged_sync cross-checks remote_manifest
    with pytest.raises(ValueError):
        sync_manifest._validate_dir_rel_posix("world\\evil")
    srv35 = tmp_path / "srv35"
    srv35.mkdir()
    empty_rm = sync_manifest.build_manifest(srv35)
    ok35, msg35 = sync_manifest.apply_staged_sync(
        srv35, "tid35",
        empty_rm,
        {"to_download": [{"path": "evil.txt", "size": 1, "sha256": "0" * 64}], "to_delete": [], "to_rename": []},
    )
    assert ok35 is False and "absent from validated remote manifest" in msg35, msg35

    # ZBH-036: _validate_rel_posix rejects '.' and backslash; numeric _10 > _2 prune order; ZIP symlink rejected
    for bad_p in (".", "a\\b", "a/./b"):
        with pytest.raises(ValueError):
            backup_manager._validate_rel_posix(bad_p)
    bkp36 = tmp_path / "bkp36"
    bkp36.mkdir()
    for sfx in (2, 10):
        arc = bkp36 / f"{backup_manager.TAR_BACKUP_PREFIX}20270101_000000_{sfx}{backup_manager.TAR_BACKUP_SUFFIX}"
        arc.write_bytes(b"x")
        sha = hashlib.sha256(b"x").hexdigest()
        Path(f"{arc}.sha256").write_text(f"{sha}  {arc.name}\n", encoding="utf-8")
    monkeypatch.setattr(backup_manager, "verify_tar_backup", lambda *_a, **_k: (True, "OK"))
    monkeypatch.setattr(backup_manager, "read_backup_owner_meta", lambda *_a, **_k: {"cluster_id": "c36"})
    backup_manager._prune_verified_archives(bkp36, prefix=backup_manager.TAR_BACKUP_PREFIX, keep=1, server_path=srv35, cluster_id="c36")
    left36 = [p.name for p in bkp36.glob("*.tar.gz")]
    assert len(left36) == 1 and left36[0].endswith("_10.tar.gz"), left36

    zip_sym = tmp_path / "sym.zip"
    with zipfile.ZipFile(zip_sym, "w") as zf:
        zi = zipfile.ZipInfo("evil_link")
        zi.external_attr = (0o120777 << 16)
        zf.writestr(zi, "/etc/passwd")
    with zipfile.ZipFile(zip_sym, "r") as zf:
        with pytest.raises(ValueError, match="symlink"):
            backup_manager._safe_extract_zip_members(zf, tmp_path / "zstage", zf.infolist(), archive_size=zip_sym.stat().st_size)

    # ZBH-037: mc_cli local API path & port validation
    for bad_api in ("//evil.com/x", "/@evil.com", "/ok\r\nX: 1"):
        with pytest.raises(ValueError):
            mc_cli._validate_local_api_path(bad_api)
    with pytest.raises(ValueError):
        mc_cli._agent_base_url({"agent_port": 99999})

    # cluster_api: Cluster Owner cannot peer-leave; sync/file blocked without active handover
    st_ca = tmp_path / "st_ca"
    st_ca.mkdir()
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(st_ca))
    sk_o, pk_o = ed25519.generate_keypair()
    sec_ca = "c" * 40
    cfg_ca = {
        "enabled": True, "cluster_id": "cca", "node_id": "host", "node_name": "Host",
        "cluster_secret": sec_ca, "cluster_owner": "alice", "admins": ["alice"],
        "peers": {"alice": {"name": "Alice", "endpoints": ["100.1.1.1:7842"], "public_key": ed25519.b64u_encode(pk_o)}},
        "server_dir": str(tmp_path / "srv_ca"), "backups_dir": str(tmp_path / "bkp_ca"),
    }
    cluster_state.save_cluster_config(cfg_ca)
    cluster_state.save_ownership({"cluster_id": "cca", "epoch": 1, "owner_id": "host", "mc_state": "stopped", "transfer_state": "idle"})
    sent_ca = []
    monkeypatch.setattr(cluster_api, "_send_json", lambda _h, obj, code=200: sent_ca.append((code, obj)))
    b_pl = json.dumps({"node_id": "alice"}).encode()
    h_pl = cluster_state.sign_cluster_headers(sec_ca, "POST", "/v1/cluster/peer-leave", b_pl, sender_id="alice", ed25519_seed=sk_o)
    h_pl["Content-Length"] = str(len(b_pl))
    cluster_api.handle_cluster_post(SimpleNamespace(headers=h_pl, rfile=io.BytesIO(b_pl)), "/v1/cluster/peer-leave", None)
    assert sent_ca[-1][0] == 403 and "Cluster Owner" in sent_ca[-1][1]["msg"]
    b_sf = json.dumps({"path": "server.properties"}).encode()
    h_sf = cluster_state.sign_cluster_headers(sec_ca, "POST", "/v1/cluster/sync/file", b_sf, sender_id="alice", ed25519_seed=sk_o)
    h_sf["Content-Length"] = str(len(b_sf))
    cluster_api.handle_cluster_post(SimpleNamespace(headers=h_sf, rfile=io.BytesIO(b_sf)), "/v1/cluster/sync/file", None)
    assert sent_ca[-1][0] == 403 and "No active handover" in sent_ca[-1][1]["msg"]

    # handover: abort_stuck_handover refuses abort when peer has pending_handover_commit
    cluster_state.save_ownership({
        "cluster_id": "cca", "epoch": 2, "owner_id": "host", "mc_state": "stopped",
        "transfer_state": "transferring", "pending_new_owner": "alice",
    })
    monkeypatch.setattr(handover, "query_peer_status", lambda *_a, **_k: (True, "OK", {"ownership": {"owner_id": "host", "epoch": 2, "pending_handover_commit": {"transfer_id": "t1"}}}))
    ok_ab, msg_ab, _ = handover.abort_stuck_handover(cfg_ca)
    assert ok_ab is False and "pending handover commit" in msg_ab, msg_ab

    # Worker JS checks: ZBH-022, ZBH-024, ZBH-025, ZBH-026, ZBH-028
    node = shutil.which("node")
    if node:
        sk_a, pk_a = ed25519.generate_keypair()
        sk_b, pk_b = ed25519.generate_keypair()
        pk_a_b64 = ed25519.b64u_encode(pk_a)
        pk_b_b64 = ed25519.b64u_encode(pk_b)
        m_hex = "a" * 64
        o_hex = "b" * 64
        b_reg_a = json.dumps({"node_id": "alice", "node_name": "Alice", "endpoints": ["100.1.1.1:7842"], "public_key": pk_a_b64, "admins": ["alice"]}).encode()
        b_reg_b = json.dumps({"node_id": "bob", "node_name": "Bob", "endpoints": ["100.1.1.2:7842"], "public_key": pk_b_b64}).encode()
        b_bad_res = json.dumps({"requester_id": "alice", "phase": "bogus"}).encode()
        b_acq_a = json.dumps({"requester_id": "alice", "requester_name": "Alice"}).encode()
        b_stop_a = json.dumps({"node_id": "alice"}).encode()
        tg_ok = ed25519.sign_transfer_grant(sk_a, cluster_id="c22", from_owner_id="alice", to_owner_id="bob", manifest_sha256=m_hex, transfer_id="tid22")
        b_ct_noman = json.dumps({"new_owner_id": "bob", "new_owner_name": "Bob", "transfer_grant": tg_ok}).encode()

        def _sh22(nid, seed, pub, action, bbytes, nonce):
            ts = str(int(time.time()))
            bh = hashlib.sha256(bbytes).hexdigest()
            canon = f"{ts}\n{nonce}\nc22\n{nid}\nPOST\n{action}\n{bh}".encode()
            return {
                "Content-Type": "application/json",
                "X-MC-Node-Id": nid,
                "X-MC-Node-Ts": ts,
                "X-MC-Node-Nonce": nonce,
                "X-MC-Node-PubKey": pub,
                "X-MC-Node-Sig": ed25519.b64u_encode(ed25519.sign(seed, canon)),
                "X-MC-Ed-Sig-Ver": "2",
            }

        tc = json.dumps({
            "b_reg_a": b_reg_a.decode(), "h_reg_a": _sh22("alice", sk_a, pk_a_b64, "register-peer", b_reg_a, "p22-1"),
            "b_reg_b": b_reg_b.decode(), "h_reg_b": _sh22("alice", sk_a, pk_a_b64, "register-peer", b_reg_b, "p22-2"),
            "b_bad_res": b_bad_res.decode(), "h_bad_res": _sh22("alice", sk_a, pk_a_b64, "reserve", b_bad_res, "p22-3"),
            "b_acq_a": b_acq_a.decode(), "h_acq_a": _sh22("alice", sk_a, pk_a_b64, "acquire", b_acq_a, "p22-4"),
            "b_stop_a": b_stop_a.decode(), "h_stop_a": _sh22("alice", sk_a, pk_a_b64, "mark-stopped", b_stop_a, "p22-5"),
            "b_ct_noman": b_ct_noman.decode(), "h_ct_noman": _sh22("bob", sk_b, pk_b_b64, "commit-transfer", b_ct_noman, "p22-6"),
            "m_hex": m_hex, "o_hex": o_hex,
        })
        js = f"""
import {{ readFileSync }} from "node:fs";
const tc = {tc};
const src = readFileSync("cloudflare_worker/worker.js", "utf8");
const patched = src.replace(/^import\\s+.*from\\s+["']cloudflare:workers["'];\\s*$/m, "class DurableObject {{ constructor(ctx, env) {{ this.ctx = ctx; this.env = env; }} }}");
const mod = await import("data:text/javascript;base64," + Buffer.from(patched, "utf8").toString("base64"));
const {{ ClusterLockDO }} = mod;
const worker = mod.default;

// ZBH-026: worker entry rejects PUT (405), bad Content-Length (400), >2MiB stream (413) with cancel
const env = {{ CLUSTER_SECRET: "s".repeat(40), CLUSTER_DO: {{ getByName: () => ({{ fetch: async () => new Response("{{}}") }}) }} }};
let r = await worker.fetch(new Request("https://w/v1/cluster/c22/state", {{ method: "PUT" }}), env);
if (r.status !== 405) throw new Error("expected 405 got " + r.status);
r = await worker.fetch(new Request("https://w/v1/cluster/c22/acquire", {{ method: "POST", headers: {{ "Content-Length": "abc" }} }}), env);
if (r.status !== 400) throw new Error("expected 400 got " + r.status);
const now = String(Math.floor(Date.now() / 1000));
const bigStream = new ReadableStream({{
  start(ctrl) {{ ctrl.enqueue(new Uint8Array(2 * 1024 * 1024 + 16)); ctrl.close(); }}
}});
r = await worker.fetch(new Request("https://w/v1/cluster/c22/acquire", {{
  method: "POST",
  headers: {{ "X-MC-Cluster-TS": now, "X-MC-Cluster-Nonce": "n1", "X-MC-Cluster-Sig": "aa".repeat(32) }},
  body: bigStream,
  duplex: "half",
}}), env);
if (r.status !== 413) throw new Error("expected 413 got " + r.status);

let saved = null;
const seen = new Map();
const pinned = new Set();
const fakeCtx = {{
  blockConcurrencyWhile: (fn) => fn(),
  storage: {{ sql: {{ exec: (sql, ...args) => {{
    if (sql.startsWith("SELECT payload")) return {{ toArray: () => saved ? [{{ payload: saved }}] : [] }};
    if (sql.startsWith("INSERT OR REPLACE INTO cluster_state")) saved = args[0];
    if (sql.startsWith("SELECT 1 FROM seen_nonces")) return {{ toArray: () => seen.has(args[0]) ? [{{ 1: 1 }}] : [] }};
    if (sql.startsWith("INSERT INTO seen_nonces")) seen.set(args[0], args[1]);
    if (sql.startsWith("INSERT OR IGNORE INTO pinned_objects")) pinned.add(args[0] + ":" + args[1]);
    if (sql.startsWith("SELECT manifest_sha FROM pinned_objects")) return {{ toArray: () => [...pinned].filter(k => k.endsWith(":" + args[0])).map(k => ({{ manifest_sha: k.split(":")[0] }})) }};
    return {{ toArray: () => [] }};
  }} }} }}
}};
const doObj = new ClusterLockDO(fakeCtx, {{}});
async function post(action, body, hdrs = {{}}) {{
  const res = await doObj.fetch(new Request("https://do.internal/c22/" + action, {{ method: "POST", body, headers: hdrs }}));
  return {{ status: res.status, data: await res.json() }};
}}
r = await post("register-peer", tc.b_reg_a, tc.h_reg_a); if (r.status !== 200) throw new Error("reg a");
r = await post("register-peer", tc.b_reg_b, tc.h_reg_b); if (r.status !== 200) throw new Error("reg b");
// ZBH-022: invalid phase rejected
r = await post("reserve", tc.b_bad_res, tc.h_bad_res); if (r.status !== 400) throw new Error("ZBH-022 expected 400, got " + r.status);
// ZBH-024: omitted manifest_sha256 rejected on dirty commit-transfer
r = await post("acquire", tc.b_acq_a, tc.h_acq_a); if (r.status !== 200) throw new Error("acq a");
r = await post("mark-stopped", tc.b_stop_a, tc.h_stop_a); if (r.status !== 200) throw new Error("stop a");
r = await post("commit-transfer", tc.b_ct_noman, tc.h_ct_noman); if (r.status !== 400) throw new Error("ZBH-024 expected 400, got " + JSON.stringify(r));
// ZBH-025: migrate legacy trusted_manifest_objects skips orphans & normalizes uppercase
const stObj = JSON.parse(saved);
stObj.trusted_manifests = [tc.m_hex.toUpperCase()];
stObj.trusted_manifest_objects = {{ [tc.m_hex]: [tc.o_hex], ["f".repeat(64)]: [tc.o_hex] }};
const pSet = new Set([tc.m_hex]);
doObj._migrateTrustedManifestObjects(stObj, pSet);
if (stObj.trusted_manifest_objects) throw new Error("ZBH-025 not deleted");
if (!pinned.has(tc.m_hex + ":" + tc.o_hex)) throw new Error("ZBH-025 missing pinned row");
if (pinned.has("f".repeat(64) + ":" + tc.o_hex)) throw new Error("ZBH-025 inserted orphan row");
console.log("PHASE22_WORKER_OK");
"""
        res = subprocess.run([node, "--input-type=module", "-e", js], capture_output=True, text=True, check=False)
        assert res.returncode == 0 and "PHASE22_WORKER_OK" in res.stdout, res.stdout + "\n" + res.stderr


def test_client_worker_contract_parity_phases_and_perms():
    """Verify every client reserve phase and DEFAULT_MEMBER_PERMS key is accepted by worker.js and cluster_api.py."""
    import hashlib
    import json
    import re
    import shutil
    import subprocess
    import time
    from pathlib import Path
    from utils import cluster_state, ed25519

    worker_src = Path("cloudflare_worker/worker.js").read_text(encoding="utf-8")
    m_phases = re.search(r"const allowedPhases = new Set\(\[([^\]]+)\]\)", worker_src)
    assert m_phases, "allowedPhases not found in worker.js"
    worker_phases = set(re.findall(r'"([^"]+)"', m_phases.group(1)))

    # Collect all literal phase="..." arguments passed to reserve_cloud_start / CloudLeaseHeartbeat
    used_phases: set[str] = set()
    for py_file in Path("utils").glob("*.py"):
        src = py_file.read_text(encoding="utf-8")
        used_phases.update(re.findall(r'phase="([a-z_]+)"', src))
    assert "pulling_cloud" in used_phases
    missing_phases = used_phases - worker_phases
    assert not missing_phases, f"Client reserve phases missing from worker.js allowedPhases: {sorted(missing_phases)}"

    m_perms = re.search(r"const allowedPermKeys = new Set\(\[([^\]]+)\]\)", worker_src)
    assert m_perms, "allowedPermKeys not found in worker.js"
    worker_perms = set(re.findall(r'"([^"]+)"', m_perms.group(1)))
    client_perms = set(cluster_state.DEFAULT_MEMBER_PERMS.keys())
    assert client_perms == worker_perms, f"Permission key drift: client={sorted(client_perms)} worker={sorted(worker_perms)}"

    ca_src = Path("utils/cluster_api.py").read_text(encoding="utf-8")
    assert "DEFAULT_MEMBER_PERMS" in ca_src and "can_kick" not in ca_src

    node = shutil.which("node")
    if node:
        sk_a, pk_a = ed25519.generate_keypair()
        sk_b, pk_b = ed25519.generate_keypair()
        pk_a_b64 = ed25519.b64u_encode(pk_a)
        pk_b_b64 = ed25519.b64u_encode(pk_b)

        def _sh(nid, seed, pub, action, bbytes, nonce):
            ts = str(int(time.time()))
            bh = hashlib.sha256(bbytes).hexdigest()
            canon = f"{ts}\n{nonce}\ncp1\n{nid}\nPOST\n{action}\n{bh}".encode()
            return {
                "Content-Type": "application/json",
                "X-MC-Node-Id": nid,
                "X-MC-Node-Ts": ts,
                "X-MC-Node-Nonce": nonce,
                "X-MC-Node-PubKey": pub,
                "X-MC-Node-Sig": ed25519.b64u_encode(ed25519.sign(seed, canon)),
                "X-MC-Ed-Sig-Ver": "2",
            }

        b_ra = json.dumps({"node_id": "alice", "node_name": "Alice", "endpoints": ["100.1.1.1:7842"], "public_key": pk_a_b64, "admins": ["alice"]}).encode()
        b_rb = json.dumps({"node_id": "bob", "node_name": "Bob", "endpoints": ["100.1.1.2:7842"], "public_key": pk_b_b64}).encode()
        b_pc = json.dumps({"requester_id": "alice", "phase": "pulling_cloud"}).encode()
        b_sp = json.dumps({"requester_id": "alice", "target_id": "bob", "permissions": {"can_backup": False}}).encode()
        tc = json.dumps({
            "b_ra": b_ra.decode(), "h_ra": _sh("alice", sk_a, pk_a_b64, "register-peer", b_ra, "cp-1"),
            "b_rb": b_rb.decode(), "h_rb": _sh("alice", sk_a, pk_a_b64, "register-peer", b_rb, "cp-2"),
            "b_pc": b_pc.decode(), "h_pc": _sh("alice", sk_a, pk_a_b64, "reserve", b_pc, "cp-3"),
            "b_sp": b_sp.decode(), "h_sp": _sh("alice", sk_a, pk_a_b64, "set-permissions", b_sp, "cp-4"),
        })
        js = f"""
import {{ readFileSync }} from "node:fs";
const tc = {tc};
const src = readFileSync("cloudflare_worker/worker.js", "utf8");
const patched = src.replace(/^import\\s+.*from\\s+["']cloudflare:workers["'];\\s*$/m, "class DurableObject {{ constructor(ctx, env) {{ this.ctx = ctx; this.env = env; }} }}");
const {{ ClusterLockDO }} = await import("data:text/javascript;base64," + Buffer.from(patched, "utf8").toString("base64"));
let saved = null;
const seen = new Map();
const fakeCtx = {{
  blockConcurrencyWhile: (fn) => fn(),
  storage: {{ sql: {{ exec: (sql, ...args) => {{
    if (sql.startsWith("SELECT payload")) return {{ toArray: () => saved ? [{{ payload: saved }}] : [] }};
    if (sql.startsWith("INSERT OR REPLACE INTO cluster_state")) saved = args[0];
    if (sql.startsWith("SELECT 1 FROM seen_nonces")) return {{ toArray: () => seen.has(args[0]) ? [{{ 1: 1 }}] : [] }};
    if (sql.startsWith("INSERT INTO seen_nonces")) seen.set(args[0], args[1]);
    return {{ toArray: () => [] }};
  }} }} }}
}};
const doObj = new ClusterLockDO(fakeCtx, {{}});
async function post(action, body, hdrs = {{}}) {{
  const r = await doObj.fetch(new Request("https://do.internal/cp1/" + action, {{ method: "POST", body, headers: hdrs }}));
  return {{ status: r.status, data: await r.json() }};
}}
let r;
r = await post("register-peer", tc.b_ra, tc.h_ra); if (r.status !== 200) throw new Error("ra");
r = await post("register-peer", tc.b_rb, tc.h_rb); if (r.status !== 200) throw new Error("rb");
r = await post("reserve", tc.b_pc, tc.h_pc);
if (r.status !== 200) throw new Error("pulling_cloud rejected: " + JSON.stringify(r));
r = await post("set-permissions", tc.b_sp, tc.h_sp);
if (r.status !== 200 || r.data.state.member_permissions?.bob?.can_backup !== false) {{
  throw new Error("can_backup not persisted: " + JSON.stringify(r));
}}
console.log("CONTRACT_PARITY_OK");
"""
        res = subprocess.run([node, "--input-type=module", "-e", js], capture_output=True, text=True, check=False)
        assert res.returncode == 0 and "CONTRACT_PARITY_OK" in res.stdout, res.stdout + "\n" + res.stderr


def test_pending_revocations_and_first_post_v2_caps(tmp_path: Path, monkeypatch):
    """Ensure offline kicks survive Cloud sync until confirmed, and first POST fetches capabilities for v2 signing."""
    from types import SimpleNamespace
    import mc_cli
    from utils import cli_pairing, cloud_sync, cluster_state, ed25519

    # 1. pending_revocations protects failed offline kick from next Cloud sync, clears once confirmed, allows re-invite
    st_dir = tmp_path / "st_rev"
    st_dir.mkdir()
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(st_dir))
    cfg = {
        "enabled": True,
        "cluster_id": "c-rev",
        "node_id": "owner",
        "node_name": "Owner",
        "cluster_owner": "owner",
        "admins": ["owner"],
        "cluster_secret": "s" * 40,
        "cloud_coordinator_url": "https://worker.example.com",
        "cloud_blob_sas_url": "https://acct.blob.core.windows.net/mc?sv=2023-11-03",
        "peers": {"bad": {"name": "Bad", "endpoints": ["100.1.1.9:7842"]}},
        "revoked_peers": [],
        "pending_revocations": [],
    }
    cluster_state.save_cluster_config(cfg)
    monkeypatch.setattr(mc_cli, "cloud_configured", lambda _c: True)
    monkeypatch.setattr(mc_cli, "remove_cloud_peer", lambda _c, _pid: (False, "offline", {}))
    def _fake_rotate(_c, revoked_node_id=""):
        cluster_state.save_cluster_config({**cluster_state.load_cluster_config(), "peers": {}, "revoked_peers": [revoked_node_id]})
        return [], []
    monkeypatch.setattr(cli_pairing, "_rotate_cluster_secret_and_sync", _fake_rotate)
    assert cli_pairing.cmd_kick(dict(cfg), "bad") == 0
    after_kick = cluster_state.load_cluster_config()
    assert "bad" in after_kick["revoked_peers"]
    assert "bad" in after_kick["pending_revocations"]

    # Next Cloud sync still lacks 'bad' in revoked_peers -> 'bad' MUST remain revoked & absent from peers
    cloud_sync._sync_peers_from_cloud_state(
        after_kick,
        {"revoked_peers": [], "peers": {"bad": {"name": "Bad", "endpoints": ["100.1.1.9:7842"]}}},
    )
    after_sync1 = cluster_state.load_cluster_config()
    assert "bad" in after_sync1["revoked_peers"]
    assert "bad" in after_sync1["pending_revocations"]
    assert "bad" not in after_sync1["peers"]

    # Once Cloud confirms 'bad' in revoked_peers -> cleared from pending_revocations
    cloud_sync._sync_peers_from_cloud_state(after_sync1, {"revoked_peers": ["bad"], "peers": {}})
    after_sync2 = cluster_state.load_cluster_config()
    assert "bad" in after_sync2["revoked_peers"]
    assert "bad" not in after_sync2["pending_revocations"]

    # Later re-invite removes 'bad' from Cloud revoked_peers -> allowed back locally
    cloud_sync._sync_peers_from_cloud_state(
        after_sync2,
        {"revoked_peers": [], "peers": {"bad": {"name": "Bad", "endpoints": ["100.1.1.9:7842"]}}},
    )
    after_reinvite = cluster_state.load_cluster_config()
    assert after_reinvite["revoked_peers"] == []
    assert "bad" in after_reinvite["peers"]

    # 2. First mutating POST in a fresh process fetches GET capabilities before signing -> sends X-MC-Ed-Sig-Ver: 2
    sk, _pk = ed25519.generate_keypair()
    monkeypatch.setattr(cluster_state, "ensure_node_keypair", lambda: (sk, _pk, ed25519.b64u_encode(_pk)))
    monkeypatch.setattr(cloud_sync, "ensure_node_keypair", lambda: (sk, _pk, ed25519.b64u_encode(_pk)))
    with cloud_sync._WORKER_CAPS_LOCK:
        cloud_sync._WORKER_ED_V2_CAPS.clear()

    seen_reqs: list[tuple[str, str, dict]] = []

    def _fake_req(method, url, data=None, headers=None, timeout=10.0, **kw):
        assert kw.get("allow_redirects") is False
        seen_reqs.append((method, url, dict(headers or {})))
        if url.endswith("/capabilities"):
            return SimpleNamespace(status_code=200, json=lambda: {"ok": True, "capabilities": {"ed25519_sig_v2": True}}, text="")
        return SimpleNamespace(status_code=200, json=lambda: {"ok": True, "state": {}}, text="")

    monkeypatch.setattr(cloud_sync.requests, "request", _fake_req)
    ok_p, code_p, _ = cloud_sync._do_request(
        {
            "cluster_id": "c-v2",
            "cluster_secret": "s" * 40,
            "node_id": "owner",
            "cloud_coordinator_url": "https://v2.example.com",
        },
        "POST",
        "acquire",
        {"requester_id": "owner"},
    )
    assert ok_p is True and code_p == 200
    assert len(seen_reqs) == 2
    assert seen_reqs[0][0] == "GET" and seen_reqs[0][1].endswith("/capabilities")
    assert seen_reqs[1][0] == "POST" and seen_reqs[1][2].get("X-MC-Ed-Sig-Ver") == "2"

    # 3. Peer receiving /v1/cluster/rotate-secret with revoked_node_id also records pending_revocations
    import io
    import json
    from utils import cluster_api

    st_p = tmp_path / "st_peer_rot"
    st_p.mkdir()
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(st_p))
    sk_o, pk_o = ed25519.generate_keypair()
    sec_old = "o" * 40
    cfg_p = {
        "enabled": True,
        "cluster_id": "c-rot",
        "node_id": "member",
        "node_name": "Member",
        "cluster_owner": "owner",
        "admins": ["owner"],
        "cluster_secret": sec_old,
        "peers": {
            "owner": {"name": "Owner", "endpoints": ["100.1.1.1:7842"], "public_key": ed25519.b64u_encode(pk_o)},
            "bad": {"name": "Bad", "endpoints": ["100.1.1.9:7842"]},
        },
        "revoked_peers": [],
        "pending_revocations": [],
    }
    cluster_state.save_cluster_config(cfg_p)
    sent_rot = []
    monkeypatch.setattr(cluster_api, "_send_json", lambda _h, obj, code=200: sent_rot.append((code, obj)))
    b_rot = json.dumps({"new_secret": "n" * 40, "revoked_node_id": "bad"}).encode("utf-8")
    h_rot = cluster_state.sign_cluster_headers(sec_old, "POST", "/v1/cluster/rotate-secret", b_rot, sender_id="owner", ed25519_seed=sk_o)
    h_rot["Content-Length"] = str(len(b_rot))
    cluster_api.handle_cluster_post(SimpleNamespace(headers=h_rot, rfile=io.BytesIO(b_rot)), "/v1/cluster/rotate-secret", None)
    assert sent_rot[-1][0] == 200, sent_rot[-1]
    after_rot = cluster_state.load_cluster_config()
    assert "bad" in after_rot["revoked_peers"]
    assert "bad" in after_rot["pending_revocations"]
    cloud_sync._sync_peers_from_cloud_state(
        after_rot,
        {"revoked_peers": [], "peers": {"bad": {"name": "Bad", "endpoints": ["100.1.1.9:7842"]}}},
    )
    after_rot_sync = cluster_state.load_cluster_config()
    assert "bad" in after_rot_sync["revoked_peers"]
    assert "bad" not in after_rot_sync["peers"]
