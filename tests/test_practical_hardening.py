from __future__ import annotations

import hashlib
import http.server
import json
import os
import re
import shutil
import socket
import socketserver
import subprocess
import sys
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import mc_cli  # noqa: E402
from utils import cloud_sync, ed25519, s3_client  # noqa: E402
from utils.cluster_state import (  # noqa: E402
    apply_signed_policy,
    generate_cluster_secret,
    get_or_create_local_token,
    is_console_command_allowed,
    normalize_console_command,
    sign_cluster_headers,
    sign_permission_policy,
    sign_worker_headers,
    verify_permission_policy,
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_owner_pinned_trusted_manifest_and_if_none_match_overwrite_protection(monkeypatch, tmp_path: Path):
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node not installed")
    if subprocess.run([node_bin, "-e", "require('node:sqlite')"], capture_output=True).returncode != 0:
        pytest.skip("node:sqlite not supported in current Node.js runtime")

    lock = threading.Lock()
    objects: dict[str, bytes] = {}
    saw_if_none_match: list[str] = []

    class TSrv(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            return

        def _key(self, raw_path: str) -> str:
            p = urllib.parse.unquote(raw_path).lstrip("/")
            return p[len("imm-bucket/"):] if p.startswith("imm-bucket/") else p

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            with lock:
                if "list-type" in qs:
                    pref = (qs.get("prefix") or [""])[0]
                    root = ET.Element("ListBucketResult")
                    ET.SubElement(root, "IsTruncated").text = "false"
                    for k, v in sorted(objects.items()):
                        if k.startswith(pref):
                            c = ET.SubElement(root, "Contents")
                            ET.SubElement(c, "Key").text = k
                            ET.SubElement(c, "Size").text = str(len(v))
                            ET.SubElement(c, "LastModified").text = "2027-01-01T00:00:00Z"
                    body = ET.tostring(root, encoding="utf-8")
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                val = objects.get(self._key(parsed.path))
            if val is None:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(val)))
            self.end_headers()
            self.wfile.write(val)

        def do_PUT(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            signed_hdrs = (qs.get("X-Amz-SignedHeaders") or [""])[0]
            if "if-none-match" not in signed_hdrs:
                self.send_response(403)
                self.end_headers()
                return
            inm = self.headers.get("If-None-Match") or ""
            saw_if_none_match.append(inm)
            if inm != "*":
                self.send_response(403)
                self.end_headers()
                return
            key = self._key(parsed.path)
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n > 0 else b""
            with lock:
                if key in objects:
                    self.send_response(412)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                objects[key] = body
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_DELETE(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            with lock:
                objects.pop(self._key(parsed.path), None)
            self.send_response(204)
            self.end_headers()

    storage_srv = TSrv(("127.0.0.1", 0), H)
    threading.Thread(target=storage_srv.serve_forever, daemon=True).start()

    secret = generate_cluster_secret()
    worker_port = _free_port()
    worker_src = (REPO_ROOT / "cloudflare_worker" / "worker.js").read_text(encoding="utf-8")
    transformed = re.sub(
        r'import\s*\{\s*DurableObject\s*\}\s*from\s*["\']cloudflare:workers["\'];?',
        "class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }",
        worker_src,
    )
    transformed = re.sub(r"export\s+class\s+ClusterLockDO", "class ClusterLockDO", transformed)
    transformed = re.sub(r"export\s+default\s+", "const workerDefault = ", transformed)
    runner = tmp_path / "w_imm.mjs"
    env_json = {
        "CLUSTER_SECRET": secret,
        "S3_ENDPOINT": f"http://127.0.0.1:{storage_srv.server_port}",
        "S3_BUCKET": "imm-bucket",
        "S3_REGION": "us-east-1",
        "S3_ACCESS_KEY": "AK_W",
        "S3_SECRET_KEY": "SK_W",
        "CLOUD_PREFIX": "imm1",
    }
    runner.write_text(
        transformed
        + """
import http from "node:http";
import { DatabaseSync } from "node:sqlite";
import fs from "node:fs";
const db = new DatabaseSync(process.argv[2]);
const envBase = JSON.parse(fs.readFileSync(process.argv[4], "utf8"));
const sql = {
  exec(q, ...p) {
    const s = db.prepare(q.trim());
    return /^SELECT/i.test(q.trim()) ? { toArray: () => s.all(...p) } : (s.run(...p), { toArray: () => [] });
  }
};
const doObj = new ClusterLockDO({ storage: { sql }, blockConcurrencyWhile: (fn) => fn() }, envBase);
const srv = http.createServer(async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const hdrs = new Headers();
  for (const [k, v] of Object.entries(req.headers)) if (v != null) hdrs.set(k, String(v));
  const wReq = new Request(`http://127.0.0.1:${process.argv[3]}${req.url}`, {
    method: req.method, headers: hdrs, body: req.method === "GET" ? undefined : Buffer.concat(chunks),
  });
  const wResp = await workerDefault.fetch(wReq, { ...envBase, CLUSTER_DO: { getByName: () => ({ fetch: (r) => doObj.fetch(r) }) } });
  res.writeHead(wResp.status, { "Content-Type": "application/json" });
  res.end(await wResp.text());
});
srv.listen(Number(process.argv[3]), "127.0.0.1");
""",
        encoding="utf-8",
    )
    env_file = tmp_path / "env.json"
    env_file.write_text(json.dumps(env_json), encoding="utf-8")
    w_proc = subprocess.Popen([node_bin, str(runner), str(tmp_path / "do.sqlite"), str(worker_port), str(env_file)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    w_url = f"http://127.0.0.1:{worker_port}"
    try:
        for _ in range(80):
            try:
                if requests.get(f"{w_url}/v1/health", timeout=0.5).status_code == 200:
                    break
            except Exception:
                time.sleep(0.05)

        st_a = tmp_path / "st_a"
        st_b = tmp_path / "st_b"
        st_a.mkdir()
        st_b.mkdir()
        srv_a = tmp_path / "srv_a"
        (srv_a / "world").mkdir(parents=True)
        (srv_a / "server.jar").write_bytes(b"JAR_IMM")
        (srv_a / "world" / "level.dat").write_bytes(b"TRUSTED_WORLD_V1")

        seed_a, pub_a_raw = ed25519.generate_keypair()
        pub_a = ed25519.b64u_encode(pub_a_raw)
        (st_a / "node_ed25519.json").write_text(json.dumps({"seed": ed25519.b64u_encode(seed_a), "public_key": pub_a}))
        cfg_a = {
            "enabled": True, "cluster_id": "alpha", "node_id": "owner-a", "node_name": "OwnerA", "os": "linux",
            "cloud_coordinator_url": w_url, "cloud_auth_mode": "presign", "cloud_storage_type": "presign",
            "cluster_secret": secret, "cluster_owner": "owner-a", "admins": ["owner-a"],
            "server_dir": str(srv_a), "backups_dir": str(tmp_path / "bak"), "server_jar": "server.jar", "public_key": pub_a,
        }
        (st_a / "cluster_config.json").write_text(json.dumps(cfg_a))

        seed_b, pub_b_raw = ed25519.generate_keypair()
        pub_b = ed25519.b64u_encode(pub_b_raw)
        (st_b / "node_ed25519.json").write_text(json.dumps({"seed": ed25519.b64u_encode(seed_b), "public_key": pub_b}))
        cfg_b = dict(cfg_a, node_id="host-b", node_name="HostB", public_key=pub_b)
        (st_b / "cluster_config.json").write_text(json.dumps(cfg_b))

        monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(st_a))
        assert cloud_sync.register_cloud_peer(cfg_a, node_id="owner-a", node_name="OwnerA")[0]
        monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(st_b))
        inv_b = ed25519.sign_invite_grant(seed_a, cluster_id="alpha", issuer_id="owner-a", target_node_id="host-b")
        assert cloud_sync.register_cloud_peer(cfg_b, node_id="host-b", node_name="HostB", invite_grant=inv_b)[0]

        # Push V1 and pin as Owner
        monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(st_a))
        ok1, msg1, s1 = cloud_sync.push_server_to_cloud(cfg_a)
        assert ok1, msg1
        assert "*" in saw_if_none_match
        sha1 = s1["manifest_sha256"]

        # Host B cannot pin/unpin (403)
        monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(st_b))
        ok_bp, msg_bp, _ = cloud_sync.pin_cloud_manifest(cfg_b, sha1)
        assert not ok_bp and "Cluster Owner" in msg_bp

        # Owner pins V1
        monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(st_a))
        ok_pin, msg_pin, _ = cloud_sync.pin_cloud_manifest(cfg_a, sha1)
        assert ok_pin, msg_pin

        # Attempt to overwrite existing object using minted PUT presigned URL must fail with HTTP 412!
        assert cloud_sync.reserve_cloud_start(cfg_a, phase="pushing")[0]
        obj_sha = hashlib.sha256(b"TRUSTED_WORLD_V1").hexdigest()
        put_res = cloud_sync.request_presigned_urls(cfg_a, [{"op": "put", "key": f"objects/{obj_sha}"}])["urls"][0]
        assert put_res["required_headers"] == {"If-None-Match": "*"}
        r_ovw = requests.put(put_res["url"], data=b"TAMPERED", headers=put_res["required_headers"], timeout=3)
        assert r_ovw.status_code == 412
        assert objects[f"imm1/objects/{obj_sha}"] == b"TRUSTED_WORLD_V1"
        cloud_sync.release_cloud_reservation(cfg_a)

        # Push V2 & V3, then cleanup with keep_manifests=1: V1 (pinned) MUST survive, V2 MUST be pruned!
        (srv_a / "world" / "level.dat").write_bytes(b"WORLD_V2")
        ok2, _, s2 = cloud_sync.push_server_to_cloud(cfg_a, expected_epoch=s1["epoch"])
        assert ok2
        (srv_a / "world" / "level.dat").write_bytes(b"WORLD_V3")
        ok3, _, s3 = cloud_sync.push_server_to_cloud(cfg_a, expected_epoch=s2["epoch"])
        assert ok3

        ok_cln, msg_cln, cln_sum = cloud_sync.cleanup_cloud_storage(cfg_a, keep_manifests=1)
        assert ok_cln, msg_cln
        assert cln_sum["deleted_manifests"] == 1
        assert f"imm1/manifests/{sha1}.json" in objects
        assert f"imm1/objects/{obj_sha}" in objects
        assert f"imm1/manifests/{s2['manifest_sha256']}.json" not in objects
        assert f"imm1/manifests/{s3['manifest_sha256']}.json" in objects

        # Worker presign delete on pinned manifest AND its referenced object are both refused (409)
        assert cloud_sync.reserve_cloud_start(cfg_a, phase="cloud_cleanup")[0]
        with pytest.raises(RuntimeError, match="409"):
            cloud_sync.request_presigned_urls(cfg_a, [{"op": "delete", "key": f"manifests/{sha1}.json"}])
        with pytest.raises(RuntimeError, match="409"):
            cloud_sync.request_presigned_urls(cfg_a, [{"op": "delete", "key": f"objects/{obj_sha}"}])
        cloud_sync.release_cloud_reservation(cfg_a)

        # Idempotent re-push of unchanged V3 (manifest PUT returns 412 -> verify digest -> succeed cleanly)
        ok3_retry, msg3_retry, _ = cloud_sync.push_server_to_cloud(cfg_a, expected_epoch=s3["epoch"])
        assert ok3_retry, msg3_retry

        # Pull accepts uppercase manifest SHA-256 and rejects malformed SHA cleanly
        dst_upper = tmp_path / "dst_upper"
        ok_up, msg_up = cloud_sync.pull_server_from_cloud(dict(cfg_a, server_dir=str(dst_upper)), manifest_sha256=s3["manifest_sha256"].upper())
        assert ok_up, msg_up
        ok_bad, _ = cloud_sync.pull_server_from_cloud(dict(cfg_a, server_dir=str(dst_upper)), manifest_sha256="not-a-sha")
        assert not ok_bad

        # Pin limit (20 max) refuses 21st pin with 409 instead of silently dropping oldest pin
        for i in range(19):
            extra_sha = f"{i + 1:064x}"
            assert cloud_sync.pin_cloud_manifest(cfg_a, extra_sha, object_shas=[])[0]
        ok_21, msg_21, _ = cloud_sync.pin_cloud_manifest(cfg_a, f"{99:064x}", object_shas=[])
        assert not ok_21 and "limit" in msg_21.lower()

        # multipart_complete presigned URL signs host;if-none-match
        assert cloud_sync.reserve_cloud_start(cfg_a, phase="pushing")[0]
        mpc = cloud_sync.request_presigned_urls(cfg_a, [{"op": "multipart_complete", "key": f"objects/{obj_sha}", "upload_id": "u-1"}])["urls"][0]
        assert "if-none-match" in mpc["url"]
        assert mpc["required_headers"] == {"If-None-Match": "*"}
        cloud_sync.release_cloud_reservation(cfg_a)
    finally:
        w_proc.terminate()
        w_proc.wait(timeout=3)
        storage_srv.shutdown()
        storage_srv.server_close()


def test_presign_list_objects_single_worker_call_per_page(monkeypatch):
    calls: list[dict[str, Any]] = []
    pages = [
        b'<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>tok2</NextContinuationToken><Contents><Key>ns/objects/aaa</Key><Size>10</Size></Contents></ListBucketResult>',
        b'<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>ns/objects/bbb</Key><Size>20</Size></Contents></ListBucketResult>',
    ]
    idx = {"n": 0}

    def fake_presign(_cfg, items, **_kw):
        calls.append(dict(items[0]))
        return {"storage_type": "s3", "prefix": "ns", "urls": [{"url": f"http://local.invalid/page/{len(calls)}"}]}

    class FakeResp:
        def __init__(self, body: bytes):
            self.status_code = 200
            self.content = body
            self.text = ""

    class FakeSess:
        def get(self, *_a, **_kw):
            b = pages[idx["n"]]
            idx["n"] += 1
            return FakeResp(b)

    monkeypatch.setattr(cloud_sync, "request_presigned_urls", fake_presign)
    monkeypatch.setattr(cloud_sync, "_http_session", lambda: FakeSess())
    stype, out = cloud_sync._presign_list_objects({"node_id": "n1"}, prefix="objects/")
    assert stype == "s3"
    assert set(out.keys()) == {"objects/aaa", "objects/bbb"}
    assert len(calls) == 2
    assert "continuation_token" not in calls[0]
    assert calls[1].get("continuation_token") == "tok2"


def test_restricted_console_allowlist_blocks_op_and_allows_list_say(tmp_path: Path):
    # Unit checks for normalization & namespace/chaining bypasses
    cfg_rest = {"allow_console": False, "console_mode": "restricted", "console_allowlist": ["list", "say"]}
    for good in ("list", "/list", "minecraft:list", "/minecraft:say Server restarting"):
        assert is_console_command_allowed(cfg_rest, good)[0], good
    for bad in ("op friend", "/op friend", "minecraft:op friend", "deop owner", "stop", "ban x", "list; op x", "say hi && stop", "say hi | id"):
        assert not is_console_command_allowed(cfg_rest, bad)[0], bad
    # Policy console_mode="restricted" / "disabled" must override allow_console=True (Linux default)
    cfg_rest_linux = {"allow_console": True, "console_mode": "restricted", "console_allowlist": ["list", "say"]}
    assert is_console_command_allowed(cfg_rest_linux, "list")[0]
    assert not is_console_command_allowed(cfg_rest_linux, "op attacker")[0]
    cfg_dis_linux = {"allow_console": True, "console_mode": "disabled"}
    assert not is_console_command_allowed(cfg_dis_linux, "list")[0]
    assert not is_console_command_allowed(cfg_dis_linux, "stop")[0]
    assert normalize_console_command("minecraft:say hi")[1] == "say"

    # Live mc_agent.py HTTP enforcement check
    state_dir = tmp_path / "con_st"
    prof_dir = state_dir / "profiles" / "con"
    srv_dir = tmp_path / "con_srv"
    prof_dir.mkdir(parents=True)
    srv_dir.mkdir(parents=True)
    (state_dir / "active_profile.txt").write_text("con\n")
    ag_port = _free_port()
    tok = get_or_create_local_token(prof_dir)
    (prof_dir / "cluster_config.json").write_text(json.dumps({
        "enabled": False, "profile_name": "con", "cluster_id": "con", "node_id": "h1", "node_name": "H1",
        "os": "linux" if os.name != "nt" else "windows", "smp_root": str(tmp_path), "server_dir": str(srv_dir),
        "backups_dir": str(tmp_path / "bak"), "mc_port": _free_port(), "voicechat_port": _free_port(),
        "agent_port": ag_port, "allow_console": False, "console_mode": "restricted", "console_allowlist": ["list", "say"],
    }))
    (prof_dir / "cluster_ownership.json").write_text(json.dumps({"cluster_id": "con", "epoch": 1, "owner_id": "h1", "mc_state": "stopped"}))
    env = os.environ.copy()
    env["MC_CLUSTER_STATE_DIR"] = str(state_dir)
    env["HOME"] = str(tmp_path / "h")
    Path(env["HOME"]).mkdir()
    proc = subprocess.Popen([sys.executable, str(REPO_ROOT / "mc_agent.py"), "--state-dir", str(prof_dir), "--port", str(ag_port)], cwd=str(REPO_ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        for _ in range(80):
            try:
                if requests.get(f"http://127.0.0.1:{ag_port}/v1/cluster/ping", timeout=0.5).status_code == 200:
                    break
            except Exception:
                time.sleep(0.05)
        hdrs = {"X-MC-Local-Token": tok, "Content-Type": "application/json"}
        assert requests.post(f"http://127.0.0.1:{ag_port}/v1/local/console/send", json={"cmd": "op attacker"}, headers=hdrs, timeout=3).status_code == 403
        assert requests.post(f"http://127.0.0.1:{ag_port}/v1/local/console/send", json={"cmd": "minecraft:op attacker"}, headers=hdrs, timeout=3).status_code == 403
        assert requests.post(f"http://127.0.0.1:{ag_port}/v1/local/console/send", json={"cmd": "list; op attacker"}, headers=hdrs, timeout=3).status_code == 400
        # Allowed command reaches controller (200 Server offline)
        r_ok = requests.post(f"http://127.0.0.1:{ag_port}/v1/local/console/send", json={"cmd": "say hello"}, headers=hdrs, timeout=3)
        assert r_ok.status_code == 200
        # Logs endpoint accessible in restricted mode
        assert requests.get(f"http://127.0.0.1:{ag_port}/v1/local/console/logs", headers=hdrs, timeout=3).status_code == 200
        # Blocked commands must be recorded in local ownership history
        own_after = json.loads((prof_dir / "cluster_ownership.json").read_text())
        blocked = [e for e in (own_after.get("history") or []) if e.get("event") == "console_command_blocked"]
        assert len(blocked) == 2
        assert "op attacker" in blocked[0]["detail"]
        assert "minecraft:op attacker" in blocked[1]["detail"]
    finally:
        proc.terminate()
        proc.wait(timeout=4)


def test_signed_owner_permission_policy_verification_expiry_and_rollback(monkeypatch, tmp_path: Path):
    seed_own, pub_own_raw = ed25519.generate_keypair()
    pub_own = ed25519.b64u_encode(pub_own_raw)
    seed_rogue, _ = ed25519.generate_keypair()

    cfg_owner = {
        "cluster_id": "pol-smp",
        "node_id": "owner-a",
        "cluster_owner": "owner-a",
        "public_key": pub_own,
        "admins": ["owner-a"],
        "member_permissions": {"host-b": {"can_host": True, "can_backup": True, "can_cleanup": False}},
        "console_mode": "restricted",
        "console_allowlist": ["list", "say"],
    }
    pol1 = sign_permission_policy(cfg_owner, revision=1, ttl_seconds=600, ed25519_seed=seed_own)
    cfg_host = {
        "cluster_id": "pol-smp",
        "node_id": "host-b",
        "cluster_owner": "owner-a",
        "peers": {"owner-a": {"public_key": pub_own}},
    }

    ok1, msg1, applied1 = apply_signed_policy(cfg_host, pol1)
    assert ok1, msg1
    assert applied1["console_mode"] == "restricted"
    assert applied1["member_permissions"]["host-b"]["can_cleanup"] is False

    # Tampered permissions rejected
    tampered = dict(pol1)
    tampered["member_permissions"] = {"host-b": {"can_host": True, "can_cleanup": True}}
    assert not apply_signed_policy(applied1, tampered)[0]

    # Unsigned rejected
    unsigned = dict(pol1)
    unsigned.pop("signature")
    assert not apply_signed_policy(applied1, unsigned)[0]

    # Wrong signer key rejected
    rogue_pol = sign_permission_policy(cfg_owner, revision=2, ttl_seconds=600, ed25519_seed=seed_rogue)
    assert not apply_signed_policy(applied1, rogue_pol)[0]

    # Revision rollback rejected after rev 2 applied
    pol2 = sign_permission_policy(cfg_owner, revision=2, ttl_seconds=600, ed25519_seed=seed_own)
    ok2, _, applied2 = apply_signed_policy(applied1, pol2)
    assert ok2
    assert not apply_signed_policy(applied2, pol1)[0]

    # Expired policy rejected
    assert not verify_permission_policy(
        pol2,
        expected_cluster_id="pol-smp",
        expected_owner_id="owner-a",
        expected_owner_pubkey=pub_own,
        min_revision=2,
        now=pol2["expires_at"] + 5,
    )[0]


def test_console_and_backup_history_logging_and_redaction(tmp_path: Path, monkeypatch):
    from utils import cluster_api, cluster_state

    assert cluster_api._sanitize_console_cmd_for_history("/login supersecret123") == "/login [redacted]"
    assert cluster_api._sanitize_console_cmd_for_history("/authme:login MySuperSecret99") == "/authme:login [redacted]"
    assert cluster_api._sanitize_console_cmd_for_history("essentials:register pw1 pw1") == "essentials:register [redacted]"
    assert cluster_api._sanitize_console_cmd_for_history("register pw1 pw1") == "register [redacted]"
    assert cluster_api._sanitize_console_cmd_for_history("op bob") == "op bob"
    long_cmd = "say " + ("a" * 120)
    san_long = cluster_api._sanitize_console_cmd_for_history(long_cmd)
    assert len(san_long) == 80 and san_long.endswith("…")

    # History cap retains up to 100 entries (matching cmd_history --limit 100)
    own = {"cluster_id": "c1", "epoch": 1, "owner_id": "h1", "history": []}
    for i in range(115):
        cluster_state.append_history(own, "console_command_sent", f"cmd=say {i}")
    assert len(own["history"]) == 100
    assert own["history"][0]["detail"] == "cmd=say 15"
    assert own["history"][-1]["detail"] == "cmd=say 114"

    # End-to-end local POST handler records sent/blocked console commands and backup_created
    prof_dir = tmp_path / "prof"
    srv_dir = tmp_path / "srv"
    bak_dir = tmp_path / "bak"
    prof_dir.mkdir()
    srv_dir.mkdir()
    bak_dir.mkdir()
    monkeypatch.setattr(cluster_state, "get_cluster_state_dir", lambda: prof_dir)
    monkeypatch.setattr(cluster_api, "get_cluster_state_dir", lambda: prof_dir)
    tok = cluster_state.get_or_create_local_token(prof_dir)
    cfg = {
        "enabled": True,
        "profile_name": "p1",
        "cluster_id": "c1",
        "node_id": "h1",
        "node_name": "H1",
        "server_dir": str(srv_dir),
        "backups_dir": str(bak_dir),
        "mc_port": 25565,
        "allow_console": True,
        "console_mode": "full",
    }
    cluster_state.save_cluster_config(cfg)
    cluster_state.save_ownership({"cluster_id": "c1", "epoch": 2, "owner_id": "h1", "history": []})

    class FakeHandler:
        def __init__(self, body_obj):
            self.path = ""
            self.client_address = ("127.0.0.1", 55555)
            self.headers = {"X-MC-Local-Token": tok, "Host": "127.0.0.1:7842"}
            self.raw_body = json.dumps(body_obj).encode()
            self.resp = None

    monkeypatch.setattr(cluster_api, "_send_json", lambda h, obj, code=200: setattr(h, "resp", (code, obj)))
    monkeypatch.setattr(cluster_api, "_read_raw_body", lambda h: h.raw_body)
    monkeypatch.setattr(cluster_api, "inspect_minecraft_runtime", lambda *a, **kw: {"running": False})

    class FakeServer:
        def send_command(self, cmd):
            return True

    h1 = FakeHandler({"cmd": "/login topsecret99"})
    assert cluster_api.handle_cluster_post(h1, "/v1/local/console/send", FakeServer())
    assert h1.resp[0] == 200 and h1.resp[1]["ok"] is True

    # Backup creation also records backup_created
    arc_file = bak_dir / "diff-2027.tar.gz"
    arc_file.write_bytes(b"ok")
    monkeypatch.setattr(
        cluster_api.backup_manager,
        "create_smart_backup",
        lambda *a, **kw: {"kind": "diff", "archive": arc_file, "msg": "ok"},
    )
    h2 = FakeHandler({"mode": "diff"})
    assert cluster_api.handle_cluster_post(h2, "/v1/local/backup", FakeServer())
    assert h2.resp[0] == 200 and h2.resp[1]["ok"] is True

    saved = cluster_state.load_ownership(cfg)
    events = [(e["event"], e["detail"]) for e in saved["history"]]
    assert ("console_command_sent", "by=h1 cmd=/login [redacted]") in events
    assert "topsecret99" not in json.dumps(saved)
    assert any(ev == "backup_created" and "diff-2027.tar.gz" in det for ev, det in events)

    # _format_history_lines strips microseconds cleanly without leaving a trailing dot
    from utils import cli_pairing
    fmt = cli_pairing._format_history_lines([
        {"at": "2027-01-01T11:19:24.123456+00:00", "event": "backup_created", "epoch": 1, "owner_id": "h1", "detail": "ok"},
        {"at": "2027-01-01T12:00:00Z", "event": "owner_transferred", "epoch": 2, "owner_id": "h2", "detail": ""},
    ], 10)
    assert "[2027-01-01 11:19:24Z]" in fmt[0]
    assert "[2027-01-01 12:00:00Z]" in fmt[1]

    # cmd_owner rollback on Cloud 403 must preserve member_permissions and signed_policy
    from unittest import mock
    cfg_own_rb = {
        "enabled": True,
        "cluster_id": "c1",
        "node_id": "owner-a",
        "cluster_owner": "owner-a",
        "admins": ["owner-a"],
        "peers": {"peer-b": {"name": "Peer B"}},
        "member_permissions": {"peer-b": {"can_host": True, "can_backup": False}},
        "signed_policy": {"policy_revision": 7, "signature": "sig-keep"},
        "cloud_coordinator_url": "https://coord.invalid",
    }
    cluster_state.save_cluster_config(cfg_own_rb)
    import mc_cli
    with mock.patch.object(mc_cli, "cloud_configured", return_value=True), \
         mock.patch.object(mc_cli, "set_cloud_owner", return_value=(False, "HTTP 403 Only Owner", {})):
        rc_rb = cli_pairing.cmd_owner(cfg_own_rb, ["transfer", "peer-b", "--yes"])
    assert rc_rb == 1
    after_rb = cluster_state.load_cluster_config()
    assert after_rb["cluster_owner"] == "owner-a"
    assert after_rb["member_permissions"]["peer-b"]["can_backup"] is False
    assert after_rb["signed_policy"]["policy_revision"] == 7
    assert after_rb["signed_policy"]["signature"] == "sig-keep"

    # /v1/local/console/logs must deny access when console_mode="disabled" even if allow_console=True
    cfg_dis = dict(cfg, allow_console=True, console_mode="disabled")
    cluster_state.save_cluster_config(cfg_dis)
    h_logs = FakeHandler({})
    assert cluster_api.handle_cluster_get(h_logs, "/v1/local/console/logs", FakeServer())
    assert h_logs.resp[0] == 403
