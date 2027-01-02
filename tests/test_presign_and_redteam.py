from __future__ import annotations

import base64
import hashlib
import http.server
import io
import json
import os
import re
import shutil
import socket
import socketserver
import subprocess
import sys
import tarfile
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from unittest import mock

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import mc_cli  # noqa: E402
from utils import backup_manager, cloud_sync, ed25519  # noqa: E402
from utils.cluster_state import (  # noqa: E402
    generate_cluster_secret,
    get_or_create_local_token,
    load_cluster_config,
    sign_cluster_headers,
    sign_worker_headers,
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def _start_presign_storage_and_worker_bridge(
    tmp_path: Path,
    secret: str,
    *,
    storage_type: str = "s3",
    prefix: str = "alpha",
) -> dict[str, Any]:
    """Start a real loopback S3/Azure HTTP object server + Node SQLite ClusterLockDO HTTP bridge."""
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node not installed")
    probe = subprocess.run([node_bin, "-e", "require('node:sqlite')"], capture_output=True, text=True)
    if probe.returncode != 0:
        pytest.skip("node:sqlite not supported in current Node.js runtime")

    lock = threading.Lock()
    objects: dict[str, bytes] = {}
    multipart: dict[str, dict[int, bytes]] = {}
    blocks: dict[str, dict[str, bytes]] = {}
    seen_sigs: list[str] = []

    class StorageHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            return

        def _send(self, code: int, body: bytes = b"", ctype: str = "application/octet-stream", hdrs: dict[str, str] | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in (hdrs or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if body and self.command != "HEAD":
                self.wfile.write(body)

        def _read_body(self) -> bytes:
            n = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(n) if n > 0 else b""

        def _key_from_path(self, raw_path: str) -> str:
            p = urllib.parse.unquote(raw_path).lstrip("/")
            for root_seg in ("presign-bucket/", "presign-container/"):
                if p.startswith(root_seg):
                    return p[len(root_seg):]
            return p

        def _check_presigned_auth(self) -> bool:
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query, keep_blank_values=True)
            if storage_type == "azure":
                if not qs.get("sig") or not qs.get("sv"):
                    self._send(403, b"Missing SAS signature")
                    return False
                seen_sigs.append(qs["sig"][0])
                return True
            if qs.get("X-Amz-Algorithm") != ["AWS4-HMAC-SHA256"] or not qs.get("X-Amz-Signature"):
                self._send(403, b"Missing SigV4 presigned signature")
                return False
            exp_s = int((qs.get("X-Amz-Expires") or ["0"])[0])
            if exp_s < 1 or exp_s > 300:
                self._send(403, b"Invalid X-Amz-Expires")
                return False
            seen_sigs.append(qs["X-Amz-Signature"][0])
            return True

        def do_GET(self) -> None:
            if not self._check_presigned_auth():
                return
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
                    self._send(200, ET.tostring(root, encoding="utf-8"), "application/xml")
                    return
                if qs.get("comp") == ["list"] and qs.get("restype") == ["container"]:
                    pref = (qs.get("prefix") or [""])[0]
                    root = ET.Element("EnumerationResults")
                    blobs_el = ET.SubElement(root, "Blobs")
                    for k, v in sorted(objects.items()):
                        if k.startswith(pref):
                            b = ET.SubElement(blobs_el, "Blob")
                            ET.SubElement(b, "Name").text = k
                            pr = ET.SubElement(b, "Properties")
                            ET.SubElement(pr, "Content-Length").text = str(len(v))
                            ET.SubElement(pr, "Last-Modified").text = "Fri, 01 Jan 2027 00:00:00 GMT"
                    self._send(200, ET.tostring(root, encoding="utf-8"), "application/xml")
                    return
                key = self._key_from_path(parsed.path)
                val = objects.get(key)
            if val is None:
                self._send(404, b"Not Found")
            else:
                self._send(200, val)

        def do_POST(self) -> None:
            if not self._check_presigned_auth():
                return
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            key = self._key_from_path(parsed.path)
            body = self._read_body()
            with lock:
                if "uploads" in qs:
                    uid = f"mpu-{len(multipart) + 1}"
                    multipart[uid] = {}
                    self._send(200, f"<InitiateMultipartUploadResult><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>".encode(), "application/xml")
                    return
                if "uploadId" in qs:
                    uid = qs["uploadId"][0]
                    parts = multipart.pop(uid, {})
                    root = ET.fromstring(body)
                    buf = bytearray()
                    for p in root.findall("./Part"):
                        buf.extend(parts[int(p.findtext("PartNumber") or "0")])
                    objects[key] = bytes(buf)
                    self._send(200, b"<CompleteMultipartUploadResult/>", "application/xml")
                    return
            self._send(400, b"Bad POST")

        def do_PUT(self) -> None:
            if not self._check_presigned_auth():
                return
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            key = self._key_from_path(parsed.path)
            body = self._read_body()
            with lock:
                if "partNumber" in qs and "uploadId" in qs:
                    uid = qs["uploadId"][0]
                    pnum = int(qs["partNumber"][0])
                    multipart.setdefault(uid, {})[pnum] = body
                    etag = hashlib.md5(body).hexdigest()
                    self._send(200, b"", hdrs={"ETag": f'"{etag}"'})
                    return
                if qs.get("comp") == ["block"]:
                    blocks.setdefault(key, {})[qs["blockid"][0]] = body
                    self._send(201, b"")
                    return
                if qs.get("comp") == ["blocklist"]:
                    root = ET.fromstring(body)
                    bmap = blocks.pop(key, {})
                    buf = bytearray()
                    for el in root.findall("./Latest"):
                        buf.extend(bmap[(el.text or "").strip()])
                    objects[key] = bytes(buf)
                    self._send(201, b"")
                    return
                objects[key] = body
            self._send(201, b"")

        def do_DELETE(self) -> None:
            if not self._check_presigned_auth():
                return
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            key = self._key_from_path(parsed.path)
            with lock:
                if "uploadId" in qs:
                    multipart.pop(qs["uploadId"][0], None)
                    self._send(204, b"")
                    return
                objects.pop(key, None)
            self._send(202, b"")

    storage_srv = _ThreadedHTTPServer(("127.0.0.1", 0), StorageHandler)
    threading.Thread(target=storage_srv.serve_forever, daemon=True).start()
    storage_base = f"http://127.0.0.1:{storage_srv.server_port}"

    worker_port = _free_port()
    db_file = tmp_path / f"do_{storage_type}.sqlite"
    worker_src = (REPO_ROOT / "cloudflare_worker" / "worker.js").read_text(encoding="utf-8")
    transformed = re.sub(
        r'import\s*\{\s*DurableObject\s*\}\s*from\s*["\']cloudflare:workers["\'];?',
        "class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }",
        worker_src,
    )
    transformed = re.sub(r"export\s+class\s+ClusterLockDO", "class ClusterLockDO", transformed)
    transformed = re.sub(r"export\s+default\s+", "const workerDefault = ", transformed)

    if storage_type == "azure":
        az_key = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode("ascii")
        worker_env = {
            "CLUSTER_SECRET": secret,
            "AZURE_STORAGE_ACCOUNT": "devacct",
            "AZURE_STORAGE_CONTAINER": "presign-container",
            "AZURE_STORAGE_KEY": az_key,
            "AZURE_BLOB_ENDPOINT": storage_base,
            "CLOUD_PREFIX": prefix,
        }
    else:
        worker_env = {
            "CLUSTER_SECRET": secret,
            "S3_ENDPOINT": storage_base,
            "S3_BUCKET": "presign-bucket",
            "S3_REGION": "us-east-1",
            "S3_ACCESS_KEY": "WORKER_ONLY_AK_NEVER_LEAK",
            "S3_SECRET_KEY": "WORKER_ONLY_SK_NEVER_LEAK",
            "CLOUD_PREFIX": prefix,
        }

    runner = tmp_path / f"worker_http_{storage_type}.mjs"
    runner.write_text(
        transformed
        + """
import http from "node:http";
import { DatabaseSync } from "node:sqlite";
import fs from "node:fs";

const dbPath = process.argv[2];
const port = Number(process.argv[3]);
const envBase = JSON.parse(fs.readFileSync(process.argv[4], "utf8"));

function makeSqlAdapter(db) {
  return {
    exec(query, ...params) {
      const clean = query.trim();
      const stmt = db.prepare(clean);
      if (/^SELECT/i.test(clean)) {
        return { toArray: () => stmt.all(...params) };
      }
      stmt.run(...params);
      return { toArray: () => [] };
    }
  };
}

let db = new DatabaseSync(dbPath);
let doInstance = new ClusterLockDO({ storage: { sql: makeSqlAdapter(db) }, blockConcurrencyWhile: (fn) => fn() }, envBase);

const server = http.createServer(async (req, res) => {
  if (req.url === "/__test/restart" && req.method === "POST") {
    db.close();
    db = new DatabaseSync(dbPath);
    doInstance = new ClusterLockDO({ storage: { sql: makeSqlAdapter(db) }, blockConcurrencyWhile: (fn) => fn() }, envBase);
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true }));
    return;
  }
  const chunks = [];
  for await (const ch of req) chunks.push(ch);
  const bodyBuf = Buffer.concat(chunks);
  const hdrs = new Headers();
  for (const [k, v] of Object.entries(req.headers)) {
    if (Array.isArray(v)) hdrs.set(k, v.join(", "));
    else if (v != null) hdrs.set(k, String(v));
  }
  const wReq = new Request(`http://127.0.0.1:${port}${req.url}`, {
    method: req.method,
    headers: hdrs,
    body: (req.method === "GET" || req.method === "HEAD") ? undefined : bodyBuf,
  });
  const env = {
    ...envBase,
    CLUSTER_DO: { getByName: () => ({ fetch: (r) => doInstance.fetch(r) }) },
  };
  const wResp = await workerDefault.fetch(wReq, env);
  const respText = await wResp.text();
  res.writeHead(wResp.status, { "Content-Type": "application/json" });
  res.end(respText);
});

server.listen(port, "127.0.0.1", () => {
  console.log("WORKER_HTTP_READY:" + port);
});
""",
        encoding="utf-8",
    )
    env_file = tmp_path / f"worker_env_{storage_type}.json"
    env_file.write_text(json.dumps(worker_env), encoding="utf-8")
    worker_proc = subprocess.Popen(
        [node_bin, str(runner), str(db_file), str(worker_port), str(env_file)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    worker_url = f"http://127.0.0.1:{worker_port}"
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if worker_proc.poll() is not None:
            out, err = worker_proc.communicate(timeout=2)
            storage_srv.shutdown()
            storage_srv.server_close()
            raise AssertionError(f"Worker bridge exited early: {out}\n{err}")
        try:
            r = requests.get(f"{worker_url}/v1/health", timeout=0.5)
            if r.status_code == 200 and r.json().get("ok"):
                break
        except Exception:
            time.sleep(0.05)

    return {
        "worker_url": worker_url,
        "worker_proc": worker_proc,
        "storage_srv": storage_srv,
        "objects": objects,
        "seen_sigs": seen_sigs,
        "worker_env": worker_env,
    }


def _stop_bridge(b: dict[str, Any]) -> None:
    proc = b["worker_proc"]
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3.0)
    b["storage_srv"].shutdown()
    b["storage_srv"].server_close()


@pytest.mark.parametrize("storage_type", ["s3", "azure"])
def test_presigned_worker_end_to_end_push_pull_cleanup_and_restart(monkeypatch, tmp_path: Path, storage_type: str):
    secret = generate_cluster_secret()
    bridge = _start_presign_storage_and_worker_bridge(tmp_path, secret, storage_type=storage_type, prefix="ns1")
    try:
        state_a = tmp_path / "st_a"
        state_b = tmp_path / "st_b"
        src_a = tmp_path / "srv_a"
        dst_b = tmp_path / "srv_b"
        (src_a / "world" / "region").mkdir(parents=True)
        (src_a / "server.jar").write_bytes(b"JAR_PRESIGN" * 256)
        (src_a / "world" / "level.dat").write_bytes(b"LEVEL_PRESIGN_V1")
        # 17 MB to exercise multipart (S3) and PutBlock/PutBlockList (Azure) via presigned URLs
        big_region = os.urandom(17 * 1024 * 1024)
        (src_a / "world" / "region" / "r.0.0.mca").write_bytes(big_region)

        monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(state_a))
        seed_a, pub_a_raw = ed25519.generate_keypair()
        pub_a = ed25519.b64u_encode(pub_a_raw)

        # Write keypair and cluster_config into state_a so sign_worker_headers resolves node-a
        (state_a).mkdir(parents=True, exist_ok=True)
        (state_a / "node_ed25519.json").write_text(
            json.dumps({"seed": ed25519.b64u_encode(seed_a), "public_key": pub_a}),
            encoding="utf-8",
        )
        cfg_a = {
            "enabled": True,
            "cluster_id": "alpha",
            "node_id": "node-a",
            "node_name": "NodeA",
            "os": "linux",
            "cloud_coordinator_url": bridge["worker_url"],
            "cloud_auth_mode": "presign",
            "cloud_storage_type": "presign",
            "cluster_secret": secret,
            "cluster_owner": "node-a",
            "admins": ["node-a"],
            "server_dir": str(src_a),
            "backups_dir": str(tmp_path / "bak_a"),
            "server_jar": "server.jar",
            "public_key": pub_a,
        }
        (state_a / "cluster_config.json").write_text(json.dumps(cfg_a), encoding="utf-8")
        assert cloud_sync.cloud_configured(cfg_a)
        assert cloud_sync.is_presign_mode(cfg_a)

        # Register node-a & verify capabilities never leak secrets
        ok_reg_a, msg_reg_a, _ = cloud_sync.register_cloud_peer(cfg_a, node_id="node-a", node_name="NodeA")
        assert ok_reg_a, msg_reg_a
        ok_cap, _, caps = cloud_sync.fetch_cloud_capabilities(cfg_a)
        assert ok_cap and caps["cloud_presign"] is True
        caps_dump = json.dumps(caps)
        assert "WORKER_ONLY_AK_NEVER_LEAK" not in caps_dump
        assert "WORKER_ONLY_SK_NEVER_LEAK" not in caps_dump

        # Push 1 -> mutate -> Push 2 so cleanup has stale manifest + object to prune
        ok_p1, msg_p1, st_p1 = cloud_sync.push_server_to_cloud(cfg_a)
        assert ok_p1, msg_p1
        assert len(bridge["seen_sigs"]) > 0
        assert any(k.startswith("ns1/manifests/") for k in bridge["objects"])

        (src_a / "world" / "level.dat").write_bytes(b"LEVEL_PRESIGN_V2")
        ok_p2, msg_p2, st_p2 = cloud_sync.push_server_to_cloud(cfg_a, expected_epoch=st_p1["epoch"])
        assert ok_p2, msg_p2

        # Register node-b with ZERO storage credentials and pull via presigned URLs
        monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(state_b))
        seed_b, pub_b_raw = ed25519.generate_keypair()
        pub_b = ed25519.b64u_encode(pub_b_raw)
        state_b.mkdir(parents=True, exist_ok=True)
        (state_b / "node_ed25519.json").write_text(
            json.dumps({"seed": ed25519.b64u_encode(seed_b), "public_key": pub_b}),
            encoding="utf-8",
        )
        cfg_b = {
            "enabled": True,
            "cluster_id": "alpha",
            "node_id": "node-b",
            "node_name": "NodeB",
            "os": "linux",
            "cloud_coordinator_url": bridge["worker_url"],
            "cloud_auth_mode": "presign",
            "cloud_storage_type": "presign",
            "cluster_secret": secret,
            "server_dir": str(dst_b),
            "backups_dir": str(tmp_path / "bak_b"),
            "server_jar": "server.jar",
            "public_key": pub_b,
        }
        (state_b / "cluster_config.json").write_text(json.dumps(cfg_b), encoding="utf-8")
        inv_b = ed25519.sign_invite_grant(seed_a, cluster_id="alpha", issuer_id="node-a", target_node_id="node-b")
        ok_reg_b, msg_reg_b, _ = cloud_sync.register_cloud_peer(cfg_b, node_id="node-b", node_name="NodeB", invite_grant=inv_b)
        assert ok_reg_b, msg_reg_b
        ok_pull, msg_pull = cloud_sync.pull_server_from_cloud(cfg_b, manifest_sha256=st_p2["manifest_sha256"])
        assert ok_pull, msg_pull
        assert (dst_b / "world" / "level.dat").read_bytes() == b"LEVEL_PRESIGN_V2"
        assert (dst_b / "world" / "region" / "r.0.0.mca").read_bytes() == big_region

        # Restart Worker DO instance and run cloud_cleanup keeping only 1 snapshot
        r_rst = requests.post(f"{bridge['worker_url']}/__test/restart", timeout=3)
        assert r_rst.status_code == 200
        monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(state_a))
        ok_cln, msg_cln, cln_sum = cloud_sync.cleanup_cloud_storage(cfg_a, keep_manifests=1)
        assert ok_cln, msg_cln
        assert cln_sum["deleted_manifests"] == 1
        assert cln_sum["deleted_objects"] >= 1
    finally:
        _stop_bridge(bridge)


def test_presign_security_matrix_authorization_scope_expiry_revocation_and_no_downgrade(monkeypatch, tmp_path: Path):
    secret = generate_cluster_secret()
    bridge = _start_presign_storage_and_worker_bridge(tmp_path, secret, storage_type="s3", prefix="sec")
    try:
        state_a = tmp_path / "sec_a"
        state_b = tmp_path / "sec_b"
        state_a.mkdir(parents=True)
        state_b.mkdir(parents=True)
        seed_a, pub_a_raw = ed25519.generate_keypair()
        seed_b, pub_b_raw = ed25519.generate_keypair()
        pub_a = ed25519.b64u_encode(pub_a_raw)
        pub_b = ed25519.b64u_encode(pub_b_raw)

        def post_worker(path: str, payload: dict[str, Any], *, actor: str = "", seed: bytes | None = None, action: str = "", bad_sig: bool = False, fixed_hmac_nonce: str = "", fixed_ed_nonce: str = "") -> tuple[int, dict[str, Any]]:
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            hdrs = sign_cluster_headers(secret, "POST", path, body)
            if fixed_hmac_nonce:
                import hmac as _hmac
                ts = hdrs["X-MC-Cluster-TS"]
                bsha = hashlib.sha256(body).hexdigest()
                hdrs["X-MC-Cluster-Nonce"] = fixed_hmac_nonce
                hdrs["X-MC-Cluster-Sig"] = _hmac.new(secret.encode(), f"POST\n{path}\n{ts}\n{fixed_hmac_nonce}\n{bsha}".encode(), hashlib.sha256).hexdigest()
            if actor and seed is not None:
                ed_h = sign_worker_headers(actor, action, body, ed25519_seed=seed)
                if fixed_ed_nonce:
                    ts = ed_h["X-MC-Node-Ts"]
                    bsha = hashlib.sha256(body).hexdigest()
                    canon = f"{ts}\n{fixed_ed_nonce}\n{actor}\nPOST\n{action}\n{bsha}".encode()
                    ed_h["X-MC-Node-Nonce"] = fixed_ed_nonce
                    ed_h["X-MC-Node-Sig"] = ed25519.b64u_encode(ed25519.sign(seed, canon))
                if bad_sig:
                    ed_h["X-MC-Node-Sig"] = ed25519.b64u_encode(b"\x00" * 64)
                hdrs.update(ed_h)
            r = requests.post(f"{bridge['worker_url']}{path}", data=body, headers=hdrs, timeout=5)
            return r.status_code, r.json()

        # Register A (owner) and B (member)
        assert post_worker("/v1/cluster/alpha/register-peer", {"node_id": "node-a", "cluster_owner": "node-a", "admins": ["node-a"], "public_key": pub_a}, actor="node-a", seed=seed_a, action="register-peer")[0] == 200
        inv_b2 = ed25519.sign_invite_grant(seed_a, cluster_id="alpha", issuer_id="node-a", target_node_id="node-b")
        assert post_worker("/v1/cluster/alpha/register-peer", {"node_id": "node-b", "public_key": pub_b, "invite_grant": inv_b2}, actor="node-b", seed=seed_b, action="register-peer")[0] == 200

        valid_obj = "objects/" + ("a" * 64)
        active_man_sha = "b" * 64
        active_man = f"manifests/{active_man_sha}.json"

        # 1. Invalid / missing Ed25519 / unpinned caller rejected
        c, _ = post_worker("/v1/cluster/alpha/presign", {"requester_id": "node-b", "op": "get", "key": valid_obj}, actor="node-b", seed=seed_b, action="presign", bad_sig=True)
        assert c == 403
        c, _ = post_worker("/v1/cluster/alpha/presign", {"requester_id": "unpinned-node", "op": "get", "key": valid_obj})
        assert c == 403

        # 2. Expiry > 300 or <= 0 rejected
        c, _ = post_worker("/v1/cluster/alpha/presign", {"requester_id": "node-b", "op": "get", "key": valid_obj, "expires_s": 301}, actor="node-b", seed=seed_b, action="presign")
        assert c == 400
        c, _ = post_worker("/v1/cluster/alpha/presign", {"requester_id": "node-b", "op": "get", "key": valid_obj, "expires_s": 0}, actor="node-b", seed=seed_b, action="presign")
        assert c == 400

        # 3. Path traversal & scope escalation rejected
        for bad_key in ["../etc/passwd", "objects/../secret", "othercluster/objects/" + "a" * 64, "/objects/" + "a" * 64, "objects/short", "objects/" + "a" * 64 + "?x=1"]:
            c, _ = post_worker("/v1/cluster/alpha/presign", {"requester_id": "node-b", "op": "get", "key": bad_key}, actor="node-b", seed=seed_b, action="presign")
            assert c == 403, f"Expected 403 for bad_key={bad_key}, got {c}"
        c, _ = post_worker("/v1/cluster/alpha/presign", {"requester_id": "node-b", "op": "list", "prefix": "../"}, actor="node-b", seed=seed_b, action="presign")
        assert c == 403

        # 4. PUT without pushing lease rejected; wrong lease owner rejected
        c, _ = post_worker("/v1/cluster/alpha/presign", {"requester_id": "node-b", "op": "put", "key": valid_obj}, actor="node-b", seed=seed_b, action="presign")
        assert c == 403
        assert post_worker("/v1/cluster/alpha/reserve", {"requester_id": "node-a", "phase": "pushing", "lease_id": "lease-a"}, actor="node-a", seed=seed_a, action="reserve")[0] == 200
        c, _ = post_worker("/v1/cluster/alpha/presign", {"requester_id": "node-b", "op": "put", "key": valid_obj}, actor="node-b", seed=seed_b, action="presign")
        assert c == 403
        # Owner with active pushing lease succeeds
        c, d_put = post_worker("/v1/cluster/alpha/presign", {"requester_id": "node-a", "op": "put", "key": valid_obj}, actor="node-a", seed=seed_a, action="presign")
        assert c == 200 and "WORKER_ONLY_SK_NEVER_LEAK" not in json.dumps(d_put)
        assert post_worker("/v1/cluster/alpha/release-reserve", {"node_id": "node-a", "lease_id": "lease-a"}, actor="node-a", seed=seed_a, action="release-reserve")[0] == 200

        # 5. PUT without can_host permission rejected even if trying to reserve
        assert post_worker("/v1/cluster/alpha/set-permissions", {"requester_id": "node-a", "target_id": "node-b", "permissions": {"can_host": False, "can_cleanup": False}}, actor="node-a", seed=seed_a, action="set-permissions")[0] == 200
        c, _ = post_worker("/v1/cluster/alpha/reserve", {"requester_id": "node-b", "phase": "pushing"}, actor="node-b", seed=seed_b, action="reserve")
        assert c == 403

        # 6. DELETE without cleanup permission or active cleanup lease rejected; active manifest protected
        assert post_worker("/v1/cluster/alpha/reserve", {"requester_id": "node-a", "phase": "pushing"}, actor="node-a", seed=seed_a, action="reserve")[0] == 200
        assert post_worker("/v1/cluster/alpha/mark-synced", {"node_id": "node-a", "manifest_sha256": active_man_sha}, actor="node-a", seed=seed_a, action="mark-synced")[0] == 200
        c, _ = post_worker("/v1/cluster/alpha/presign", {"requester_id": "node-b", "op": "delete", "key": valid_obj}, actor="node-b", seed=seed_b, action="presign")
        assert c == 403
        assert post_worker("/v1/cluster/alpha/reserve", {"requester_id": "node-a", "phase": "cloud_cleanup"}, actor="node-a", seed=seed_a, action="reserve")[0] == 200
        c, _ = post_worker("/v1/cluster/alpha/presign", {"requester_id": "node-a", "op": "delete", "key": active_man}, actor="node-a", seed=seed_a, action="presign")
        assert c == 409
        assert post_worker("/v1/cluster/alpha/release-reserve", {"node_id": "node-a"}, actor="node-a", seed=seed_a, action="release-reserve")[0] == 200

        # 7. Replay rejection on both HMAC nonce & Ed25519 nonce
        c1, _ = post_worker("/v1/cluster/alpha/presign", {"requester_id": "node-b", "op": "get", "key": valid_obj}, actor="node-b", seed=seed_b, action="presign", fixed_hmac_nonce="dup_hmac_n1", fixed_ed_nonce="dup_ed_n1")
        assert c1 == 200
        c2, _ = post_worker("/v1/cluster/alpha/presign", {"requester_id": "node-b", "op": "get", "key": valid_obj}, actor="node-b", seed=seed_b, action="presign", fixed_hmac_nonce="dup_hmac_n1", fixed_ed_nonce="dup_ed_n2")
        assert c2 == 401
        c3, _ = post_worker("/v1/cluster/alpha/presign", {"requester_id": "node-b", "op": "get", "key": valid_obj}, actor="node-b", seed=seed_b, action="presign", fixed_hmac_nonce="dup_hmac_n3", fixed_ed_nonce="dup_ed_n1")
        assert c3 == 403

        # 8. Revoked member rejected before and after DO restart
        assert post_worker("/v1/cluster/alpha/remove-peer", {"requester_id": "node-a", "node_id": "node-b"}, actor="node-a", seed=seed_a, action="remove-peer")[0] == 200
        c, _ = post_worker("/v1/cluster/alpha/presign", {"requester_id": "node-b", "op": "get", "key": valid_obj}, actor="node-b", seed=seed_b, action="presign")
        assert c == 403
        assert requests.post(f"{bridge['worker_url']}/__test/restart", timeout=3).status_code == 200
        c, _ = post_worker("/v1/cluster/alpha/register-peer", {"node_id": "node-b", "public_key": pub_b}, actor="node-b", seed=seed_b, action="register-peer")
        assert c == 403

        # 9. No silent downgrade: presign failure MUST NOT fall back to legacy credentials
        monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(state_b))
        (state_b / "node_ed25519.json").write_text(json.dumps({"seed": ed25519.b64u_encode(seed_b), "public_key": pub_b}), encoding="utf-8")
        srv_b = tmp_path / "srv_no_downgrade"
        srv_b.mkdir()
        cfg_strict = {
            "enabled": True,
            "cluster_id": "alpha",
            "node_id": "node-b",
            "node_name": "NodeB",
            "cloud_coordinator_url": bridge["worker_url"],
            "cloud_auth_mode": "presign",
            "cloud_storage_type": "presign",
            # Even if stale legacy keys exist locally, strict presign mode MUST NOT use them!
            "cloud_s3_endpoint": "http://127.0.0.1:1",
            "cloud_s3_bucket": "stale",
            "cloud_s3_access_key": "STALE_AK",
            "cloud_s3_secret_key": "STALE_SK",
            "cluster_secret": secret,
            "server_dir": str(srv_b),
            "backups_dir": str(tmp_path / "bak_nd"),
        }
        ok_nd, msg_nd = cloud_sync.pull_server_from_cloud(cfg_strict, manifest_sha256=active_man_sha)
        assert not ok_nd
        assert "403" in msg_nd or "authorization failed" in msg_nd.lower()
        assert "STALE_SK" not in msg_nd
    finally:
        _stop_bridge(bridge)


def test_pairing_token_presign_omits_provider_secrets_and_strips_on_join(monkeypatch, tmp_path: Path):
    st_a = tmp_path / "pair_a"
    st_b = tmp_path / "pair_b"
    srv_a = tmp_path / "srv_a"
    srv_a.mkdir(parents=True)
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(st_a))

    from utils.cluster_state import save_cluster_config, save_ownership
    secret = generate_cluster_secret()
    save_cluster_config({
        "enabled": True,
        "cluster_id": "presign-smp",
        "node_id": "owner-a",
        "node_name": "OwnerA",
        "smp_root": str(tmp_path / "smp_a"),
        "server_dir": str(srv_a),
        "backups_dir": str(tmp_path / "bak_a"),
        "cluster_secret": secret,
        "cloud_coordinator_url": "https://worker.example.workers.dev",
        "cloud_auth_mode": "presign",
        "cloud_storage_type": "presign",
        # Simulate stale legacy secrets on owner that must NEVER enter a presign invite token
        "cloud_blob_sas_url": "https://acct.blob.core.windows.net/c?sig=NEVER_EXPORT",
        "cloud_s3_access_key": "NEVER_EXPORT_AK",
        "cloud_s3_secret_key": "NEVER_EXPORT_SK",
        "duckdns_domain": "test.duckdns.org",
        "duckdns_token": "NEVER_EXPORT_DDNS",
        "cluster_owner": "owner-a",
        "admins": ["owner-a"],
    })
    save_ownership({"cluster_id": "presign-smp", "epoch": 1, "owner_id": "owner-a", "owner_name": "OwnerA"})

    buf = io.StringIO()
    with mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")), \
         mock.patch.object(mc_cli, "_detect_local_endpoints", return_value=["127.0.0.1:7842"]), \
         mock.patch.object(mc_cli, "register_cloud_peer", return_value=(True, "ok", {})), \
         mock.patch("sys.stdout", buf):
        rc = mc_cli.main(["pair-init", "--invite"])
    assert rc == 0
    m = re.search(r"MCHOST-PAIR-v1:[A-Za-z0-9_=-]+", buf.getvalue())
    assert m is not None
    tok = m.group(0)
    raw_b64 = tok.split("MCHOST-PAIR-v1:", 1)[1]
    decoded = json.loads(base64.urlsafe_b64decode(raw_b64.encode("ascii")).decode("utf-8"))
    assert decoded["v"] == 3
    assert decoded["cloud_auth_mode"] == "presign"
    for forbidden in ("cloud_blob_sas_url", "cloud_s3_access_key", "cloud_s3_secret_key", "cloud_s3_endpoint", "cloud_s3_bucket"):
        assert not decoded.get(forbidden), f"Secret field {forbidden} leaked into presign invite token"
    assert decoded.get("duckdns_token") == ""

    # Joining friend strips any injected legacy secrets if cloud_auth_mode == presign
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(st_b))
    decoded["cloud_s3_secret_key"] = "INJECTED_SECRET"
    tampered_tok = "MCHOST-PAIR-v1:" + base64.urlsafe_b64encode(json.dumps(decoded).encode("utf-8")).decode("ascii")
    with mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")), \
         mock.patch.object(mc_cli, "register_cloud_peer", return_value=(True, "ok", {})), \
         mock.patch("utils.cli_pairing.announce_self_to_peers", return_value=[]), \
         mock.patch("sys.stdout", new_callable=io.StringIO):
        rc_j = mc_cli.main(["pair-join", tampered_tok, "--my-id", "friend-b", "--my-name", "FriendB"])
    assert rc_j == 0
    cfg_b = load_cluster_config()
    assert cfg_b["cloud_auth_mode"] == "presign"
    assert cfg_b["cloud_s3_secret_key"] == ""
    assert cfg_b["cloud_blob_sas_url"] == ""
    assert cloud_sync.cloud_configured(cfg_b)


def test_archive_traversal_symlink_escape_and_invalid_server_start_failure_injection(monkeypatch, tmp_path: Path):
    # 1. Malicious tar archive with '..' traversal and symlink entry must be rejected cleanly
    srv = tmp_path / "srv"
    srv.mkdir()
    (srv / "world").mkdir()
    (srv / "world" / "level.dat").write_bytes(b"SAFE_ORIGINAL")

    bad_tar = tmp_path / "evil.tar.gz"
    with tarfile.open(bad_tar, "w:gz") as tf:
        info = tarfile.TarInfo("../../etc/evil")
        payload = b"pwn"
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    ok_bad, msg_bad = backup_manager.restore_tar_backup(bad_tar, srv, force=True)
    assert not ok_bad
    assert "unsafe" in msg_bad.lower() or "path" in msg_bad.lower() or "missing" in msg_bad.lower() or "invalid" in msg_bad.lower()
    assert (srv / "world" / "level.dat").read_bytes() == b"SAFE_ORIGINAL"

    # 2. Missing JAR and occupied port must fail start cleanly without leaving stuck state
    state_dir = tmp_path / "agent_fail_st"
    prof_dir = state_dir / "profiles" / "failtest"
    prof_dir.mkdir(parents=True)
    (state_dir / "active_profile.txt").write_text("failtest\n", encoding="utf-8")
    ag_port = _free_port()
    mc_port = _free_port()
    tok = get_or_create_local_token(prof_dir)
    cfg = {
        "enabled": False,
        "profile_name": "failtest",
        "cluster_id": "failtest",
        "node_id": "fail-node",
        "node_name": "FailNode",
        "os": "linux" if os.name != "nt" else "windows",
        "smp_root": str(tmp_path),
        "server_dir": str(srv),
        "backups_dir": str(tmp_path / "bak"),
        "server_jar": "nonexistent.jar",
        "mc_port": mc_port,
        "voicechat_port": _free_port(),
        "agent_port": ag_port,
    }
    (prof_dir / "cluster_config.json").write_text(json.dumps(cfg), encoding="utf-8")
    (prof_dir / "cluster_ownership.json").write_text(
        json.dumps({"cluster_id": "failtest", "epoch": 1, "owner_id": "fail-node", "mc_state": "stopped", "transfer_state": "idle"}),
        encoding="utf-8",
    )

    env = os.environ.copy()
    env["MC_CLUSTER_STATE_DIR"] = str(state_dir)
    env["HOME"] = str(tmp_path / "home")
    Path(env["HOME"]).mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen(
        [sys.executable, str(REPO_ROOT / "mc_agent.py"), "--state-dir", str(prof_dir), "--port", str(ag_port)],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        for _ in range(80):
            try:
                if requests.get(f"http://127.0.0.1:{ag_port}/v1/cluster/ping", timeout=0.5).status_code == 200:
                    break
            except Exception:
                time.sleep(0.05)
        hdrs = {"X-MC-Local-Token": tok, "Content-Type": "application/json"}
        r_missing = requests.post(f"http://127.0.0.1:{ag_port}/v1/local/start", json={"providers": []}, headers=hdrs, timeout=10)
        assert r_missing.status_code >= 400 or not r_missing.json().get("ok")
        own_after = json.loads((prof_dir / "cluster_ownership.json").read_text(encoding="utf-8"))
        assert own_after["mc_state"] == "stopped"

        # Invalid Content-Length header on raw socket must return 400
        with socket.create_connection(("127.0.0.1", ag_port), timeout=3) as sock:
            sock.sendall(
                f"POST /v1/local/start HTTP/1.1\r\nHost: 127.0.0.1\r\nX-MC-Local-Token: {tok}\r\nContent-Length: notanumber\r\nConnection: close\r\n\r\n".encode("ascii")
            )
            raw_resp = sock.recv(4096).decode("latin1", errors="replace")
            assert "400" in raw_resp.splitlines()[0]
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=4)


def test_presign_pull_and_push_refresh_expired_403_urls(monkeypatch, tmp_path):
    """Expired 300s presigned URLs returning HTTP 403 must refresh cleanly and succeed on retry."""
    import hashlib
    from utils import cloud_sync
    from utils.sync_manifest import build_manifest

    srv_dir = tmp_path / "srv"
    region_dir = srv_dir / "world" / "region"
    region_dir.mkdir(parents=True)
    file_bytes = b"WORLD_CHUNK_DATA_V1"
    jar_bytes = b"JAR_STUB"
    lvl_bytes = b"LVL_STUB"
    (region_dir / "r.0.0.mca").write_bytes(file_bytes)
    (srv_dir / "server.jar").write_bytes(jar_bytes)
    (srv_dir / "world" / "level.dat").write_bytes(lvl_bytes)
    sha = hashlib.sha256(file_bytes).hexdigest()
    blobs_by_sha = {
        hashlib.sha256(b).hexdigest(): b
        for b in (file_bytes, jar_bytes, lvl_bytes)
    }
    manifest_obj = build_manifest(srv_dir)
    manifest_sha = manifest_obj["manifest_sha256"]

    # Clean destination dir for pull test
    dst_dir = tmp_path / "dst"
    dst_dir.mkdir()
    bkp_dir = tmp_path / "backups"
    bkp_dir.mkdir()
    cfg_pull = {
        "enabled": True,
        "cluster_id": "c-exp",
        "node_id": "n1",
        "node_name": "Node 1",
        "cloud_coordinator_url": "https://coord.example",
        "cloud_auth_mode": "presign",
        "cluster_secret": "s" * 32,
        "server_dir": str(dst_dir),
        "backups_dir": str(bkp_dir),
        "pre_sync_backup": "off",
    }

    # --- 1. Pull refreshes expired GET URL on HTTP 403 ---
    obj_get_attempts = []
    presign_get_reqs = []

    class _FakeResp:
        def __init__(self, code: int, body: bytes = b"", json_obj=None):
            self.status_code = code
            self._body = body
            self._json = json_obj

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def json(self):
            return self._json

        def iter_content(self, chunk_size=1024):
            yield self._body

    class _FakeSess:
        def get(self, url, stream=True, timeout=300.0, **kwargs):
            assert kwargs.get("allow_redirects") is False
            if "manifests/" in url:
                return _FakeResp(200, json_obj=manifest_obj)
            obj_get_attempts.append(url)
            if "expired-get" in url:
                return _FakeResp(403, b"Expired")
            obj_sha = url.rsplit("/", 1)[-1]
            return _FakeResp(200, blobs_by_sha[obj_sha])

    def _fake_presign_get(_cfg, items, expires_s=300):
        keys = [it["key"] for it in items]
        presign_get_reqs.append(keys)
        if any("manifests/" in k for k in keys):
            return {"storage_type": "r2", "prefix": "", "urls": [{"url": f"https://r2.example/ok/{it['key']}"} for it in items]}
        # First object batch returns expired URLs; subsequent refresh returns fresh URLs.
        tag = "expired-get" if sum(1 for req in presign_get_reqs if any("objects/" in k for k in req)) == 1 else "fresh-get"
        return {"storage_type": "r2", "prefix": "", "urls": [{"url": f"https://r2.example/{tag}/{it['key']}"} for it in items]}

    monkeypatch.setattr(cloud_sync, "_http_session", lambda: _FakeSess())
    monkeypatch.setattr(cloud_sync, "request_presigned_urls", _fake_presign_get)
    monkeypatch.setattr(cloud_sync, "fetch_cloud_capabilities", lambda _cfg: {"cloud_presign": True, "storage_type": "r2"})
    ok_pull, msg_pull = cloud_sync.pull_server_from_cloud(cfg_pull, manifest_sha256=manifest_sha)
    assert ok_pull, msg_pull
    assert any("expired-get" in u for u in obj_get_attempts)
    assert any("fresh-get" in u for u in obj_get_attempts)
    assert (dst_dir / "world" / "region" / "r.0.0.mca").read_bytes() == file_bytes

    # --- 2. Push refreshes expired PUT URL on HTTP 403 ---
    cfg_push = dict(cfg_pull, server_dir=str(srv_dir))
    put_refresh = []
    upload_urls = []

    class _DummyLease:
        lost_error = ""

        def acquire(self):
            return True, "", {"epoch": 1, "owner_id": "n1"}

        def close(self):
            pass

    def _fake_presign_put(_cfg, items, expires_s=300):
        keys = [it["key"] for it in items]
        put_refresh.append(keys)
        obj_calls = sum(1 for req in put_refresh if any("objects/" in k for k in req))
        tag = "expired-put" if obj_calls == 1 and any("objects/" in k for k in keys) else "fresh-put"
        return {"storage_type": "r2", "prefix": "", "urls": [{"url": f"https://r2.example/{tag}/{it['key']}", "required_headers": {}} for it in items]}

    def _fake_s3_upload(_sess, _cfg, bname, fp, sz, **kw):
        u = kw.get("presigned_url", "")
        upload_urls.append(u)
        if "expired-put" in u:
            raise RuntimeError("S3 upload failed (HTTP 403): Request has expired")
        return bname

    monkeypatch.setattr(cloud_sync, "request_presigned_urls", _fake_presign_put)
    monkeypatch.setattr(cloud_sync, "_presign_list_objects", lambda *_a, **_kw: ("r2", {}))
    monkeypatch.setattr(cloud_sync, "_CloudLeaseHeartbeat", lambda *_a, **_kw: _DummyLease())
    monkeypatch.setattr(cloud_sync.s3_client, "upload_file", _fake_s3_upload)
    monkeypatch.setattr(cloud_sync.s3_client, "upload_bytes", lambda *_a, **_kw: None)
    monkeypatch.setattr(cloud_sync, "_do_request", lambda *_a, **_kw: (True, 200, {"ok": True, "state": {"epoch": 1, "owner_id": "n1", "sync_state": "synced"}}))
    monkeypatch.setattr(cloud_sync, "fetch_cloud_capabilities", lambda _cfg: {"cloud_presign": True, "storage_type": "r2"})
    ok_push, msg_push, _ = cloud_sync.push_server_to_cloud(cfg_push, expected_epoch=1)
    assert ok_push, msg_push
    assert any("expired-put" in u and sha in u for u in upload_urls)
    assert any("fresh-put" in u and sha in u for u in upload_urls)


def test_presign_cleanup_refreshes_expired_403_delete_urls(monkeypatch, tmp_path):
    """Expired 300s presigned DELETE URLs returning HTTP 403 must refresh cleanly during cleanup."""
    import hashlib
    from utils import cloud_sync
    from utils.sync_manifest import build_manifest

    srv_dir = tmp_path / "srv"
    (srv_dir / "world").mkdir(parents=True)
    (srv_dir / "server.jar").write_bytes(b"JAR_STUB")
    (srv_dir / "world" / "level.dat").write_bytes(b"LVL_STUB")
    active_manifest = build_manifest(srv_dir)
    active_sha = active_manifest["manifest_sha256"]
    active_blob_sha = hashlib.sha256(b"JAR_STUB").hexdigest()
    stale_manifest_sha = "a" * 64
    orphan_obj_sha = "b" * 64

    cfg = {
        "enabled": True,
        "cluster_id": "c-clean",
        "node_id": "n1",
        "node_name": "Node 1",
        "cloud_coordinator_url": "https://coord.example",
        "cloud_auth_mode": "presign",
        "cluster_secret": "s" * 32,
        "server_dir": str(srv_dir),
    }

    class _DummyLease:
        lost_error = ""

        def acquire(self):
            return True, "", {"epoch": 1, "owner_id": "n1"}

        def close(self):
            pass

    class _FakeResp:
        status_code = 200

        def json(self):
            return active_manifest

    class _FakeSess:
        def get(self, _url, timeout=30.0, **kwargs):
            assert kwargs.get("allow_redirects") is False
            return _FakeResp()

    del_url_batches = []
    del_attempts = []

    def _fake_presign(_cfg, items, expires_s=300):
        ops = [it["op"] for it in items]
        if all(op == "get" for op in ops):
            return {"storage_type": "r2", "prefix": "", "urls": [{"url": f"https://r2.example/get/{it['key']}"} for it in items]}
        del_url_batches.append([it["key"] for it in items])
        tag = "expired-del" if len(del_url_batches) == 1 else "fresh-del"
        return {"storage_type": "r2", "prefix": "", "urls": [{"url": f"https://r2.example/{tag}/{it['key']}"} for it in items]}

    def _fake_list(_cfg, prefix=""):
        if prefix == "manifests/":
            return "r2", {
                f"manifests/{active_sha}.json": {"size": 100, "last_modified_ts": 200.0},
                f"manifests/{stale_manifest_sha}.json": {"size": 100, "last_modified_ts": 100.0},
            }
        return "r2", {
            f"objects/{active_blob_sha}": {"size": 8},
            f"objects/{orphan_obj_sha}": {"size": 64},
        }

    def _fake_delete(_sess, _cfg, bname, presigned_url=""):
        del_attempts.append((bname, presigned_url))
        if "expired-del" in presigned_url:
            raise RuntimeError(f"S3 delete failed for {bname} (HTTP 403): Request has expired")

    monkeypatch.setattr(cloud_sync, "_CloudLeaseHeartbeat", lambda *_a, **_kw: _DummyLease())
    monkeypatch.setattr(cloud_sync, "fetch_cloud_state", lambda _cfg: (True, "", {"mc_state": "stopped", "sync_state": "synced", "manifest_sha256": active_sha, "trusted_manifests": []}))
    monkeypatch.setattr(cloud_sync, "_presign_list_objects", _fake_list)
    monkeypatch.setattr(cloud_sync, "_http_session", lambda: _FakeSess())
    monkeypatch.setattr(cloud_sync, "request_presigned_urls", _fake_presign)
    monkeypatch.setattr(cloud_sync.s3_client, "delete_object", _fake_delete)

    ok, msg, summary = cloud_sync.cleanup_cloud_storage(cfg, keep_manifests=1)
    assert ok, msg
    assert summary["deleted_manifests"] == 1
    assert summary["deleted_objects"] == 1
    assert any(b == f"manifests/{stale_manifest_sha}.json" and "expired-del" in u for b, u in del_attempts)
    assert any(b == f"manifests/{stale_manifest_sha}.json" and "fresh-del" in u for b, u in del_attempts)
    assert any(b == f"objects/{orphan_obj_sha}" and "expired-del" in u for b, u in del_attempts)
    assert any(b == f"objects/{orphan_obj_sha}" and "fresh-del" in u for b, u in del_attempts)

    # Non-403 failure returns (False, msg, summary) cleanly instead of crashing with a traceback
    monkeypatch.setattr(cloud_sync.s3_client, "delete_object", lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("S3 delete failed (HTTP 500): boom")))
    ok_fail, msg_fail, _ = cloud_sync.cleanup_cloud_storage(cfg, keep_manifests=1)
    assert not ok_fail
    assert "stale manifests" in msg_fail.lower()
    assert "500" in msg_fail
