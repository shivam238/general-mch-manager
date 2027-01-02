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

from utils import backup_manager, cloud_sync, ed25519, s3_client
from utils.cluster_state import (
    ensure_node_keypair,
    generate_cluster_secret,
    get_or_create_local_token,
    sign_cluster_headers,
    sign_worker_headers,
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _isolated_env(home_dir: Path, state_dir: Path) -> dict[str, str]:
    env = os.environ.copy()
    home_dir.mkdir(parents=True, exist_ok=True)
    state_dir.mkdir(parents=True, exist_ok=True)
    env["HOME"] = str(home_dir)
    env["USERPROFILE"] = str(home_dir)
    env["XDG_STATE_HOME"] = str(home_dir / ".local" / "state")
    env["XDG_CONFIG_HOME"] = str(home_dir / ".config")
    env["XDG_CACHE_HOME"] = str(home_dir / ".cache")
    env["LOCALAPPDATA"] = str(home_dir / "AppData" / "Local")
    env["APPDATA"] = str(home_dir / "AppData" / "Roaming")
    env["MC_CLUSTER_STATE_DIR"] = str(state_dir)
    env.pop("MC_SERVER_PROFILE", None)
    return env


def _run_cli(env: dict[str, str], *cli_args: str, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(REPO_ROOT / "mc_cli.py"), *cli_args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _start_agent(env: dict[str, str], state_dir: Path, port: int) -> subprocess.Popen[str]:
    proc = subprocess.Popen(
        [sys.executable, str(REPO_ROOT / "mc_agent.py"), "--state-dir", str(state_dir), "--port", str(port)],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + 12.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise AssertionError(f"mc_agent exited early rc={proc.returncode}: {out}\n{err}")
        try:
            r = requests.get(f"http://127.0.0.1:{port}/v1/cluster/ping", timeout=0.6)
            if r.status_code == 200 and r.json().get("ok"):
                return proc
        except Exception:
            time.sleep(0.1)
    proc.kill()
    proc.communicate(timeout=2)
    raise AssertionError(f"mc_agent did not become ready on port {port}")


def _stop_proc(proc: subprocess.Popen[Any]) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=4.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=4.0)


def _compile_test_mc_jar(build_dir: Path) -> Path:
    java_bin = shutil.which("java")
    javac_bin = shutil.which("javac")
    jar_bin = shutil.which("jar")
    if not (java_bin and javac_bin and jar_bin):
        pytest.skip("JDK (java/javac/jar) not available for isolated Java server test")
    src = build_dir / "TestMcServer.java"
    src.write_text(
        """
import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.util.Properties;

public class TestMcServer {
    public static void main(String[] args) throws Exception {
        int port = 25565;
        Properties props = new Properties();
        File pf = new File("server.properties");
        if (pf.exists()) {
            try (FileInputStream fis = new FileInputStream(pf)) { props.load(fis); }
            port = Integer.parseInt(props.getProperty("server-port", "25565").trim());
        }
        Files.createDirectories(Paths.get("world/region"));
        Files.write(Paths.get("world/level.dat"), "LEVEL_DAT_V1".getBytes("UTF-8"));
        Files.write(Paths.get("world/region/r.0.0.mca"), new byte[4096]);
        Files.createDirectories(Paths.get("logs"));
        try (ServerSocket ss = new ServerSocket(port, 8, InetAddress.getByName("127.0.0.1"))) {
            String ready = "[00:00:01] [Server thread/INFO]: Done (0.12s)! For help, type \\"help\\"";
            Files.write(Paths.get("logs/latest.log"), (ready + "\\n").getBytes("UTF-8"));
            System.out.println(ready);
            System.out.flush();
            BufferedReader br = new BufferedReader(new InputStreamReader(System.in));
            String line;
            while ((line = br.readLine()) != null) {
                line = line.trim();
                if ("stop".equalsIgnoreCase(line)) {
                    String closing = "[00:00:02] [Server thread/INFO]: Stopping the server";
                    Files.write(
                        Paths.get("logs/latest.log"),
                        (ready + "\\n" + closing + "\\n").getBytes("UTF-8")
                    );
                    System.out.println(closing);
                    System.out.flush();
                    break;
                }
            }
        }
    }
}
""".strip(),
        encoding="utf-8",
    )
    subprocess.run([javac_bin, str(src)], cwd=str(build_dir), check=True, timeout=30)
    jar_path = build_dir / "server.jar"
    subprocess.run(
        [jar_bin, "cfe", str(jar_path), "TestMcServer", "TestMcServer.class"],
        cwd=str(build_dir),
        check=True,
        timeout=30,
    )
    return jar_path


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def _run_local_storage_servers(state: dict[str, Any]) -> tuple[_ThreadedHTTPServer, str, str]:
    lock = threading.Lock()
    objects: dict[str, bytes] = {}
    multipart: dict[str, dict[int, bytes]] = {}
    blocks: dict[str, dict[str, bytes]] = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _read_body(self) -> bytes:
            n = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(n) if n > 0 else b""

        def _send(self, code: int, body: bytes = b"", ctype: str = "application/octet-stream", headers: dict[str, str] | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if body and self.command != "HEAD":
                self.wfile.write(body)

        def _key_from_path(self, raw_path: str) -> str:
            p = urllib.parse.unquote(raw_path).lstrip("/")
            for prefix in ("test-bucket/", "test-container/"):
                if p.startswith(prefix):
                    return p[len(prefix):]
            return p

        def do_HEAD(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            key = self._key_from_path(parsed.path)
            with lock:
                blob = objects.get(key)
            if blob is None:
                self._send(404)
            else:
                self._send(200, b"", headers={"Content-Length": str(len(blob))})

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            with lock:
                state["requests"].append(("GET", self.path))
                if state.get("inject_503_once"):
                    state["inject_503_once"] = False
                    self._send(503, b"Service Unavailable")
                    return
                if "list-type" in qs:
                    pref = (qs.get("prefix") or [""])[0]
                    root = ET.Element("ListBucketResult")
                    ET.SubElement(root, "IsTruncated").text = "false"
                    for k, val in sorted(objects.items()):
                        if k.startswith(pref):
                            c_el = ET.SubElement(root, "Contents")
                            ET.SubElement(c_el, "Key").text = k
                            ET.SubElement(c_el, "Size").text = str(len(val))
                            ET.SubElement(c_el, "LastModified").text = "2027-01-01T00:00:00Z"
                    self._send(200, ET.tostring(root, encoding="utf-8"), "application/xml")
                    return
                if qs.get("comp") == ["list"] and qs.get("restype") == ["container"]:
                    pref = (qs.get("prefix") or [""])[0]
                    root = ET.Element("EnumerationResults")
                    blobs_el = ET.SubElement(root, "Blobs")
                    for k, val in sorted(objects.items()):
                        if k.startswith(pref):
                            b_el = ET.SubElement(blobs_el, "Blob")
                            ET.SubElement(b_el, "Name").text = k
                            props = ET.SubElement(b_el, "Properties")
                            ET.SubElement(props, "Content-Length").text = str(len(val))
                            ET.SubElement(props, "Last-Modified").text = "Fri, 01 Jan 2027 00:00:00 GMT"
                    self._send(200, ET.tostring(root, encoding="utf-8"), "application/xml")
                    return
                key = self._key_from_path(parsed.path)
                blob = objects.get(key)
            if blob is None:
                self._send(404, b"Not Found")
            else:
                self._send(200, blob)

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            key = self._key_from_path(parsed.path)
            body = self._read_body()
            with lock:
                state["requests"].append(("POST", self.path))
                if "uploads" in qs:
                    uid = f"u-{len(multipart) + 1}"
                    multipart[uid] = {}
                    xml = f"<InitiateMultipartUploadResult><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>".encode()
                    self._send(200, xml, "application/xml")
                    return
                if "uploadId" in qs:
                    uid = qs["uploadId"][0]
                    parts = multipart.pop(uid, {})
                    root = ET.fromstring(body)
                    assembled = bytearray()
                    for p in root.findall("./Part"):
                        pnum = int(p.findtext("PartNumber") or "0")
                        assembled.extend(parts[pnum])
                    objects[key] = bytes(assembled)
                    self._send(200, b"<CompleteMultipartUploadResult/>", "application/xml")
                    return
            self._send(400, b"Bad POST")

        def do_PUT(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            key = self._key_from_path(parsed.path)
            body = self._read_body()
            with lock:
                state["requests"].append(("PUT", self.path))
                if state.get("reject_403"):
                    self._send(403, b"<Error><Code>AccessDenied</Code><AWSAccessKeyId>AKIASECRETKEYEXAMPLE</AWSAccessKeyId></Error>")
                    return
                if "partNumber" in qs and "uploadId" in qs:
                    uid = qs["uploadId"][0]
                    pnum = int(qs["partNumber"][0])
                    multipart.setdefault(uid, {})[pnum] = body
                    etag = hashlib.md5(body).hexdigest()
                    self._send(200, b"", headers={"ETag": f'"{etag}"'})
                    return
                if qs.get("comp") == ["block"]:
                    bid = qs["blockid"][0]
                    blocks.setdefault(key, {})[bid] = body
                    self._send(201, b"")
                    return
                if qs.get("comp") == ["blocklist"]:
                    root = ET.fromstring(body)
                    assembled = bytearray()
                    bmap = blocks.pop(key, {})
                    for el in root.findall("./Latest"):
                        assembled.extend(bmap[(el.text or "").strip()])
                    objects[key] = bytes(assembled)
                    self._send(201, b"")
                    return
                objects[key] = body
            self._send(201, b"")

        def do_DELETE(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            key = self._key_from_path(parsed.path)
            with lock:
                state["requests"].append(("DELETE", self.path))
                if state.get("deny_delete_403"):
                    self._send(403, b"<Error><Code>AccessDenied</Code></Error>")
                    return
                if "uploadId" in qs:
                    multipart.pop(qs["uploadId"][0], None)
                    self._send(204, b"")
                    return
                objects.pop(key, None)
            self._send(202, b"")

    srv = _ThreadedHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{srv.server_port}"
    state["objects"] = objects
    return srv, f"{base}", f"{base}/test-container?sv=2023-11-03&sp=rcwl&sig=SUPERSECRET_AZ_SAS_VALUE"


def test_secret_redaction_strips_azure_sas_s3_xml_and_query_tokens():
    err = RuntimeError(
        "HTTPSConnectionPool(host='acct.blob.core.windows.net', port=443): "
        "Max retries exceeded with url: /cont/objects/abc?sv=2023-11-03&sp=rcwl&sig=TOPSECRET_SIG_XYZ123 "
        "(Caused by SSLError('cert failed'))"
    )
    short_msg = cloud_sync._short_network_error(err)
    assert "TOPSECRET_SIG_XYZ123" not in short_msg
    assert "sig=***" in short_msg

    s3_err_text = (
        "<Error><Code>SignatureDoesNotMatch</Code>"
        "<AWSAccessKeyId>AKIA1234567890SECRET</AWSAccessKeyId>"
        "<SignatureProvided>deadbeefsig</SignatureProvided></Error> "
        "https://s3.example.com/b/k?X-Amz-Signature=deadbeef999&X-Amz-Credential=AKIA123/20270101"
    )
    red = s3_client.redact_cloud_secrets(s3_err_text)
    assert "AKIA1234567890SECRET" not in red
    assert "deadbeefsig" not in red
    assert "deadbeef999" not in red
    assert "***" in red


def test_local_s3_and_azure_protocol_push_pull_cleanup_and_failure_paths(monkeypatch, tmp_path: Path):
    storage_state: dict[str, Any] = {"requests": []}
    srv, base_url, sas_url = _run_local_storage_servers(storage_state)
    try:
        # Local coordinator state stub tracking epoch & manifest across push -> pull -> cleanup
        do_state = {
            "epoch": 1,
            "owner_id": "node-a",
            "owner_name": "NodeA",
            "mc_state": "stopped",
            "sync_state": "synced",
            "manifest_sha256": "",
        }

        def fake_do_request(_cfg, _method, action, payload=None, **_kwargs):
            if action == "state":
                return True, 200, {"ok": True, "state": dict(do_state)}
            if action in ("reserve", "release-reserve"):
                return True, 200, {"ok": True, "state": dict(do_state)}
            if action == "mark-synced":
                do_state["epoch"] += 1
                do_state["manifest_sha256"] = str((payload or {}).get("manifest_sha256") or "")
                do_state["sync_state"] = "synced"
                do_state["mc_state"] = "stopped"
                return True, 200, {"ok": True, "state": dict(do_state)}
            return True, 200, {"ok": True, "state": dict(do_state)}

        monkeypatch.setattr(cloud_sync, "_do_request", fake_do_request)
        monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(tmp_path / "state"))

        src_dir = tmp_path / "src_srv"
        (src_dir / "world" / "region").mkdir(parents=True)
        (src_dir / "server.jar").write_bytes(b"JAR_CONTENT" * 1024)
        (src_dir / "world" / "level.dat").write_bytes(b"LEVEL_BYTES" * 128)
        # 17 MB region file to exercise S3 multipart AND Azure Put Block / Put Block List over real HTTP
        big_data = os.urandom(17 * 1024 * 1024)
        (src_dir / "world" / "region" / "r.0.0.mca").write_bytes(big_data)

        s3_cfg = {
            "node_id": "node-a",
            "node_name": "NodeA",
            "cluster_id": "proto-smp",
            "cluster_secret": "x" * 40,
            "cloud_coordinator_url": "https://coord.invalid",
            "cloud_storage_type": "s3",
            "cloud_s3_endpoint": base_url,
            "cloud_s3_bucket": "test-bucket",
            "cloud_s3_access_key": "AKIA_TEST_KEY",
            "cloud_s3_secret_key": "SECRET_TEST_KEY",
            "cloud_prefix": "smp1",
            "server_dir": str(src_dir),
            "backups_dir": str(tmp_path / "backups"),
            "server_jar": "server.jar",
        }

        ok_push, msg_push, st_push = cloud_sync.push_server_to_cloud(s3_cfg)
        assert ok_push, msg_push
        assert any("uploads=" in p for m, p in storage_state["requests"] if m == "POST")

        dst_dir = tmp_path / "dst_srv"
        dst_s3_cfg = dict(s3_cfg, node_id="node-b", server_dir=str(dst_dir))
        storage_state["inject_503_once"] = True
        ok_pull, msg_pull = cloud_sync.pull_server_from_cloud(dst_s3_cfg, manifest_sha256=st_push["manifest_sha256"])
        assert ok_pull, msg_pull
        assert (dst_dir / "world" / "region" / "r.0.0.mca").read_bytes() == big_data

        # Verify corrupted object in storage fails SHA-256 verification cleanly
        raw_objs = storage_state["objects"]
        jar_sha = hashlib.sha256(b"JAR_CONTENT" * 1024).hexdigest()
        saved_jar = raw_objs[f"smp1/objects/{jar_sha}"]
        raw_objs[f"smp1/objects/{jar_sha}"] = b"TAMPERED_BYTES" * 1024
        dst_tamper = tmp_path / "dst_tamper"
        ok_bad, msg_bad = cloud_sync.pull_server_from_cloud(
            dict(s3_cfg, node_id="node-c", server_dir=str(dst_tamper)),
            manifest_sha256=st_push["manifest_sha256"],
        )
        assert not ok_bad
        assert not (dst_tamper / "server.jar").exists()
        raw_objs[f"smp1/objects/{jar_sha}"] = saved_jar

        # Verify Azure SAS container path (BlockBlob + PutBlock + PutBlockList + cleanup 403 redaction)
        storage_state["objects"].clear()
        az_cfg = {
            "node_id": "node-a",
            "node_name": "NodeA",
            "cluster_id": "proto-az",
            "cluster_secret": "x" * 40,
            "cloud_coordinator_url": "https://coord.invalid",
            "cloud_storage_type": "azure",
            "cloud_blob_sas_url": sas_url,
            "cloud_prefix": "az1",
            "server_dir": str(src_dir),
            "backups_dir": str(tmp_path / "backups_az"),
            "server_jar": "server.jar",
        }
        ok_az_up, msg_az_up, st_az = cloud_sync.push_server_to_cloud(az_cfg)
        assert ok_az_up, msg_az_up
        assert any("comp=blocklist" in p for m, p in storage_state["requests"] if m == "PUT")

        dst_az = tmp_path / "dst_az"
        ok_az_dl, msg_az_dl = cloud_sync.pull_server_from_cloud(
            dict(az_cfg, node_id="node-b", server_dir=str(dst_az)),
            manifest_sha256=st_az["manifest_sha256"],
        )
        assert ok_az_dl, msg_az_dl
        assert (dst_az / "world" / "level.dat").read_bytes() == b"LEVEL_BYTES" * 128

        # 403 on S3 upload must redact AWSAccessKeyId from error message
        storage_state["reject_403"] = True
        ok_403, msg_403, _ = cloud_sync.push_server_to_cloud(
            dict(s3_cfg, cloud_prefix="s3_err_test"),
        )
        assert not ok_403
        assert "AKIASECRETKEYEXAMPLE" not in msg_403
    finally:
        srv.shutdown()
        srv.server_close()


def test_cloudflare_worker_sqlite_do_persistence_and_adversarial_inputs(tmp_path: Path):
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node not installed")
    probe = subprocess.run([node_bin, "-e", "require('node:sqlite')"], capture_output=True, text=True)
    if probe.returncode != 0:
        pytest.skip("node:sqlite not supported in current Node.js runtime")

    worker_src = (REPO_ROOT / "cloudflare_worker" / "worker.js").read_text(encoding="utf-8")
    transformed = re.sub(
        r'import\s*\{\s*DurableObject\s*\}\s*from\s*["\']cloudflare:workers["\'];?',
        "class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }",
        worker_src,
    )
    transformed = re.sub(r"export\s+class\s+ClusterLockDO", "class ClusterLockDO", transformed)
    transformed = re.sub(r"export\s+default\s+", "const workerDefault = ", transformed)
    db_file = tmp_path / "do_state.sqlite"
    secret = generate_cluster_secret()
    seed_a, pub_a_raw = ed25519.generate_keypair()
    seed_b, pub_b_raw = ed25519.generate_keypair()
    pub_a = ed25519.b64u_encode(pub_a_raw)
    pub_b = ed25519.b64u_encode(pub_b_raw)

    # Precompute signed headers in Python so we verify true end-to-end Python <-> JS crypto interoperability!
    def build_signed_req(method: str, cid: str, action: str, body_obj: Any, raw_override: str | None = None, signer: tuple[str, bytes] | None = None, ts_offset: int = 0, fixed_nonce: str = "") -> dict[str, Any]:
        path = f"/v1/cluster/{cid}/{action}"
        if raw_override is not None:
            raw_b = raw_override.encode("utf-8")
        elif body_obj is None:
            raw_b = b""
        else:
            raw_b = json.dumps(body_obj, separators=(",", ":")).encode("utf-8")
        hdrs = sign_cluster_headers(secret, method, path, raw_b)
        if ts_offset:
            import hmac as _hmac
            ts_str = str(int(time.time()) + ts_offset)
            nonce_str = fixed_nonce or hdrs["X-MC-Cluster-Nonce"]
            body_sha = hashlib.sha256(raw_b).hexdigest()
            msg = f"{method.upper()}\n{path}\n{ts_str}\n{nonce_str}\n{body_sha}".encode("utf-8")
            hdrs["X-MC-Cluster-TS"] = ts_str
            hdrs["X-MC-Cluster-Nonce"] = nonce_str
            hdrs["X-MC-Cluster-Sig"] = _hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
        elif fixed_nonce:
            import hmac as _hmac
            ts_str = hdrs["X-MC-Cluster-TS"]
            body_sha = hashlib.sha256(raw_b).hexdigest()
            msg = f"{method.upper()}\n{path}\n{ts_str}\n{fixed_nonce}\n{body_sha}".encode("utf-8")
            hdrs["X-MC-Cluster-Nonce"] = fixed_nonce
            hdrs["X-MC-Cluster-Sig"] = _hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
        if signer:
            nid, kp_seed = signer
            hdrs.update(sign_worker_headers(nid, action, raw_b, ed25519_seed=kp_seed))
        return {"method": method, "url": f"https://worker.test{path}", "headers": hdrs, "body": raw_b.decode("utf-8")}

    inv_b = ed25519.sign_invite_grant(seed_a, cluster_id="alpha", issuer_id="node-a", target_node_id="node-b")
    requests_plan = {
        "reg_a": build_signed_req("POST", "alpha", "register-peer", {"node_id": "node-a", "node_name": "Alpha", "endpoints": ["100.64.0.1:7842"], "cluster_owner": "node-a", "admins": ["node-a"], "public_key": pub_a}, signer=("node-a", seed_a)),
        "reg_b": build_signed_req("POST", "alpha", "register-peer", {"node_id": "node-b", "node_name": "Beta", "endpoints": ["100.64.0.2:7842"], "public_key": pub_b, "invite_grant": inv_b}, signer=("node-b", seed_b)),
        "acq_a": build_signed_req("POST", "alpha", "acquire", {"requester_id": "node-a", "requester_name": "Alpha"}, signer=("node-a", seed_a)),
        "acq_b_conflict": build_signed_req("POST", "alpha", "acquire", {"requester_id": "node-b", "requester_name": "Beta"}, signer=("node-b", seed_b)),
        "spoof_a_with_b_key": build_signed_req("POST", "alpha", "acquire", {"requester_id": "node-a", "requester_name": "Attacker"}, signer=("node-b", seed_b)),
        "bad_json": build_signed_req("POST", "alpha", "acquire", None, raw_override="{not-valid-json"),
        "null_json": build_signed_req("POST", "alpha", "acquire", None, raw_override="null"),
        "array_json": build_signed_req("POST", "alpha", "acquire", None, raw_override="[1,2,3]"),
        "expired_ts": build_signed_req("POST", "alpha", "state", {}, ts_offset=-600),
        "replay_1": build_signed_req("GET", "alpha", "state", None, fixed_nonce="fixedreplaynonce1234"),
        "replay_2": build_signed_req("GET", "alpha", "state", None, fixed_nonce="fixedreplaynonce1234"),
        "mark_stopped_a": build_signed_req("POST", "alpha", "mark-stopped", {"node_id": "node-a"}, signer=("node-a", seed_a)),
        "mark_synced_a": build_signed_req("POST", "alpha", "mark-synced", {"node_id": "node-a", "manifest_sha256": "a" * 64, "expected_epoch": 1}, signer=("node-a", seed_a)),
        "state_after": build_signed_req("GET", "alpha", "state", None),
    }

    runner = tmp_path / "run_worker.mjs"
    runner.write_text(
        transformed
        + """
import { DatabaseSync } from "node:sqlite";
import assert from "node:assert/strict";
import fs from "node:fs";

const dbPath = process.argv[2];
const plan = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const secretVal = process.argv[4];

function makeSqlAdapter(db) {
  return {
    exec(query, ...params) {
      const clean = query.trim();
      const stmt = db.prepare(clean);
      const isSelect = /^SELECT/i.test(clean);
      if (isSelect) {
        const rows = stmt.all(...params);
        return { toArray: () => rows };
      }
      stmt.run(...params);
      return { toArray: () => [] };
    }
  };
}

class DoHost {
  constructor() {
    this.db = new DatabaseSync(dbPath);
    const makeCtx = (db) => ({ storage: { sql: makeSqlAdapter(db) }, blockConcurrencyWhile: (fn) => fn() });
    this.doObj = new ClusterLockDO(makeCtx(this.db), {});
  }
  resetInstance() {
    this.db.close();
    this.db = new DatabaseSync(dbPath);
    const makeCtx = (db) => ({ storage: { sql: makeSqlAdapter(db) }, blockConcurrencyWhile: (fn) => fn() });
    this.doObj = new ClusterLockDO(makeCtx(this.db), {});
  }
  makeEnv() {
    const self = this;
    return {
      CLUSTER_SECRET: secretVal,
      CLUSTER_DO: {
        getByName() {
          return { fetch: (req) => self.doObj.fetch(req) };
        }
      }
    };
  }
}

(async () => {
  const host = new DoHost();
  const call = async (spec, rawBytesOverride) => {
    const env = host.makeEnv();
    const headers = new Headers(spec.headers || {});
    const req = new Request(spec.url, {
      method: spec.method,
      headers,
      body: spec.method === "GET" ? undefined : (rawBytesOverride || spec.body || ""),
    });
    const resp = await workerDefault.fetch(req, env);
    return { status: resp.status, json: await resp.json() };
  };

  assert.equal((await call(plan.reg_a)).status, 200);
  assert.equal((await call(plan.reg_b)).status, 200);
  const acqA = await call(plan.acq_a);
  assert.equal(acqA.status, 200);
  assert.equal(acqA.json.state.owner_id, "node-a");

  assert.equal((await call(plan.acq_b_conflict)).status, 409);
  assert.equal((await call(plan.spoof_a_with_b_key)).status, 403);
  assert.equal((await call(plan.bad_json)).status, 400);
  assert.equal((await call(plan.null_json)).status, 400);
  assert.equal((await call(plan.array_json)).status, 400);
  assert.equal((await call(plan.expired_ts)).status, 401);
  assert.equal((await call(plan.replay_1)).status, 200);
  assert.equal((await call(plan.replay_2)).status, 401);

  // Oversized payload > 2 MiB must return 413
  const bigReq = new Request("https://worker.test/v1/cluster/alpha/acquire", {
    method: "POST",
    headers: { "Content-Length": String(3 * 1024 * 1024) },
    body: "{}",
  });
  const bigResp = await workerDefault.fetch(bigReq, host.makeEnv());
  assert.equal(bigResp.status, 413);

  assert.equal((await call(plan.mark_stopped_a)).status, 200);
  assert.equal((await call(plan.mark_synced_a)).status, 200);

  // Recreate ClusterLockDO from SQLite on disk to verify true persistence across DO restarts
  host.resetInstance();
  const after = await call(plan.state_after);
  assert.equal(after.status, 200);
  assert.equal(after.json.state.owner_id, "node-a");
  assert.equal(after.json.state.sync_state, "synced");
  assert.equal(after.json.state.epoch, 2);
  assert.equal(after.json.state.public_keys["node-b"], """ + json.dumps(pub_b) + """);
  console.log("WORKER_SQLITE_INTEGRATION_OK");
})();
""",
        encoding="utf-8",
    )
    plan_file = tmp_path / "plan.json"
    plan_file.write_text(json.dumps(requests_plan), encoding="utf-8")
    res = subprocess.run(
        [node_bin, str(runner), str(db_file), str(plan_file), secret],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert res.returncode == 0, f"Worker node test failed:\nSTDOUT:{res.stdout}\nSTDERR:{res.stderr}"
    assert "WORKER_SQLITE_INTEGRATION_OK" in res.stdout


def test_real_two_node_p2p_agents_pairing_handover_and_red_team_attacks(monkeypatch, tmp_path: Path):
    port_a = _free_port()
    port_b = _free_port()
    home_a = tmp_path / "home_a"
    state_a = tmp_path / "state_a"
    home_b = tmp_path / "home_b"
    state_b = tmp_path / "state_b"
    env_a = _isolated_env(home_a, state_a)
    env_b = _isolated_env(home_b, state_b)

    srv_a = tmp_path / "smp_a" / "server"
    (srv_a / "world" / "region").mkdir(parents=True)
    (srv_a / "server.jar").write_bytes(b"SERVER_JAR_V1" * 512)
    (srv_a / "world" / "level.dat").write_bytes(b"WORLD_LEVEL_A")
    (srv_a / "world" / "region" / "r.0.0.mca").write_bytes(b"REGION_CHUNK_A" * 2048)

    secret = generate_cluster_secret()
    prof_dir_a = state_a / "profiles" / "alpha-smp"
    prof_dir_a.mkdir(parents=True, exist_ok=True)
    (state_a / "active_profile.txt").write_text("alpha-smp\n", encoding="utf-8")

    # Ensure Node A's Ed25519 keypair exists inside its isolated state_dir before booting agent
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(state_a))
    monkeypatch.setenv("MC_SERVER_PROFILE", "alpha-smp")
    seed_a, _, pub_a = ensure_node_keypair(prof_dir_a)
    tok_a = get_or_create_local_token(prof_dir_a)

    cfg_a = {
        "enabled": True,
        "profile_name": "alpha-smp",
        "cluster_id": "alpha-smp",
        "node_id": "host-a",
        "node_name": "HostA",
        "os": "linux" if os.name != "nt" else "windows",
        "smp_root": str(tmp_path / "smp_a"),
        "server_dir": str(srv_a),
        "backups_dir": str(tmp_path / "smp_a" / "backups"),
        "server_jar": "server.jar",
        "mc_port": _free_port(),
        "voicechat_port": _free_port(),
        "agent_port": port_a,
        "cluster_secret": secret,
        "public_key": pub_a,
        "cluster_owner": "host-a",
        "admins": ["host-a"],
        "peers": {},
    }
    (prof_dir_a / "cluster_config.json").write_text(json.dumps(cfg_a), encoding="utf-8")
    (prof_dir_a / "cluster_ownership.json").write_text(
        json.dumps({"cluster_id": "alpha-smp", "epoch": 1, "owner_id": "host-a", "owner_name": "HostA", "mc_state": "stopped", "transfer_state": "idle"}),
        encoding="utf-8",
    )

    proc_a = _start_agent(env_a, prof_dir_a, port_a)
    proc_b = None
    try:
        # Step 1: Real CLI pair-init on Node A -> real CLI pair-join on Node B
        init_res = _run_cli(
            env_a,
            "pair-init",
            "--invite",
            "--my-id", "host-a",
            "--my-name", "HostA",
            "--my-ip", "127.0.0.1",
            "--port", str(port_a),
        )
        assert init_res.returncode == 0, init_res.stderr
        m_tok = re.search(r"MCHOST-PAIR-v1:[A-Za-z0-9_=-]+", init_res.stdout)
        assert m_tok is not None, init_res.stdout
        invite_tok = m_tok.group(0)

        srv_b_root = tmp_path / "smp_b"
        join_res = _run_cli(
            env_b,
            "pair-join",
            invite_tok,
            "--my-id", "host-b",
            "--my-name", "HostB",
            "--my-ip", "127.0.0.1",
            "--port", str(port_b),
            "--smp-root", str(srv_b_root),
        )
        assert join_res.returncode == 0, join_res.stderr

        # Node A should now have host-b pinned via announce_self_to_peers!
        cfg_a_after_join = json.loads((prof_dir_a / "cluster_config.json").read_text(encoding="utf-8"))
        assert "host-b" in cfg_a_after_join["peers"]
        assert cfg_a_after_join["peers"]["host-b"].get("public_key")

        # Boot Node B's live mc_agent.py
        prof_dir_b = state_b / "profiles" / "alpha-smp"
        if not prof_dir_b.exists():
            prof_dir_b = state_b
        proc_b = _start_agent(env_b, prof_dir_b, port_b)

        # Step 2: Live HTTP Red-Team attacks against Node A's real HTTP server
        # Attack A: Origin CSRF + Host DNS rebinding + missing local token
        r_no_tok = requests.get(f"http://127.0.0.1:{port_a}/v1/local/status", timeout=3)
        assert r_no_tok.status_code == 401

        r_csrf = requests.get(
            f"http://127.0.0.1:{port_a}/v1/local/status",
            headers={"X-MC-Local-Token": tok_a, "Origin": "https://attacker.example"},
            timeout=3,
        )
        assert r_csrf.status_code == 403

        r_rebind = requests.get(
            f"http://127.0.0.1:{port_a}/v1/local/status",
            headers={"X-MC-Local-Token": tok_a, "Host": "attacker.example:7842"},
            timeout=3,
        )
        assert r_rebind.status_code == 403

        # Attack B: Spoof X-MC-Sender=host-a signed with attacker's Ed25519 key while knowing cluster_secret
        rogue_seed, _ = ed25519.generate_keypair()
        prep_body = json.dumps({"requester_id": "host-a", "requester_name": "Rogue", "from_epoch": 1}, separators=(",", ":")).encode()
        spoof_hdrs = sign_cluster_headers(secret, "POST", "/v1/cluster/handover/prepare", prep_body, sender_id="host-a", ed25519_seed=rogue_seed)
        r_spoof = requests.post(f"http://127.0.0.1:{port_a}/v1/cluster/handover/prepare", data=prep_body, headers=spoof_hdrs, timeout=3)
        assert r_spoof.status_code == 403

        # Attack C: Replay identical signed GET /v1/cluster/status request
        ok_hdrs = sign_cluster_headers(secret, "GET", "/v1/cluster/status", b"", sender_id="host-b")
        r_ok1 = requests.get(f"http://127.0.0.1:{port_a}/v1/cluster/status", headers=ok_hdrs, timeout=3)
        assert r_ok1.status_code == 200
        r_replay = requests.get(f"http://127.0.0.1:{port_a}/v1/cluster/status", headers=ok_hdrs, timeout=3)
        assert r_replay.status_code == 401

        # Attack D: Path traversal on /v1/cluster/sync/file
        trav_path = "/v1/cluster/sync/file?path=../../etc/passwd"
        trav_hdrs = sign_cluster_headers(secret, "GET", trav_path, b"", sender_id="host-b")
        r_trav = requests.get(f"http://127.0.0.1:{port_a}{trav_path}", headers=trav_hdrs, timeout=3)
        assert r_trav.status_code in (400, 403, 404)

        # Attack E: Non-object JSON on handover prepare
        bad_hdrs = sign_cluster_headers(secret, "POST", "/v1/cluster/handover/prepare", b"null", sender_id="host-a", ed25519_seed=seed_a)
        r_null = requests.post(f"http://127.0.0.1:{port_a}/v1/cluster/handover/prepare", data=b"null", headers=bad_hdrs, timeout=3)
        assert r_null.status_code == 400

        # Step 3: Real P2P Handover B <- A via real HTTP agents
        ho_res = _run_cli(env_b, "handover")
        assert ho_res.returncode == 0, f"Handover stdout={ho_res.stdout}\nstderr={ho_res.stderr}"
        assert (srv_b_root / "server" / "world" / "level.dat").read_bytes() == b"WORLD_LEVEL_A"
        assert (srv_b_root / "server" / "world" / "region" / "r.0.0.mca").read_bytes() == b"REGION_CHUNK_A" * 2048

        # Mutate world on B and hand it back to A
        (srv_b_root / "server" / "world" / "level.dat").write_bytes(b"WORLD_LEVEL_B_UPDATED")
        ho_back = _run_cli(env_a, "handover")
        assert ho_back.returncode == 0, f"Handover back stdout={ho_back.stdout}\nstderr={ho_back.stderr}"
        assert (srv_a / "world" / "level.dat").read_bytes() == b"WORLD_LEVEL_B_UPDATED"
    finally:
        if proc_b is not None:
            _stop_proc(proc_b)
        _stop_proc(proc_a)


def test_real_openjdk_server_lifecycle_backup_restore_and_crash_recovery(tmp_path: Path):
    jar_build = tmp_path / "jar_build"
    jar_build.mkdir()
    built_jar = _compile_test_mc_jar(jar_build)

    home_dir = tmp_path / "home"
    state_dir = tmp_path / "state"
    env = _isolated_env(home_dir, state_dir)

    smp_root = tmp_path / "live_java_smp"
    srv_dir = smp_root / "server"
    bak_dir = smp_root / "backups"
    srv_dir.mkdir(parents=True)
    bak_dir.mkdir(parents=True)
    shutil.copy2(built_jar, srv_dir / "pmw-e2e-mock-mc.jar")

    mc_port = _free_port()
    vc_port = _free_port()
    ag_port = _free_port()
    (srv_dir / "eula.txt").write_text("eula=true\n", encoding="utf-8")
    (srv_dir / "server.properties").write_text(f"server-port={mc_port}\nserver-ip=127.0.0.1\n", encoding="utf-8")

    prof_dir = state_dir / "profiles" / "java-test"
    prof_dir.mkdir(parents=True)
    (state_dir / "active_profile.txt").write_text("java-test\n", encoding="utf-8")
    tok = get_or_create_local_token(prof_dir)
    cfg = {
        "enabled": False,
        "profile_name": "java-test",
        "cluster_id": "java-test",
        "node_id": "java-host",
        "node_name": "JavaHost",
        "os": "linux" if os.name != "nt" else "windows",
        "smp_root": str(smp_root),
        "server_dir": str(srv_dir),
        "backups_dir": str(bak_dir),
        "server_jar": "pmw-e2e-mock-mc.jar",
        "mc_port": mc_port,
        "voicechat_port": vc_port,
        "agent_port": ag_port,
        "min_ram": "128M",
        "max_ram": "256M",
        "allow_console": True,
        "startup_timeout_seconds": 30,
    }
    (prof_dir / "cluster_config.json").write_text(json.dumps(cfg), encoding="utf-8")
    (prof_dir / "cluster_ownership.json").write_text(
        json.dumps({"cluster_id": "java-test", "epoch": 1, "owner_id": "java-host", "owner_name": "JavaHost", "mc_state": "stopped", "transfer_state": "idle"}),
        encoding="utf-8",
    )

    proc = _start_agent(env, prof_dir, ag_port)
    try:
        hdrs = {"X-MC-Local-Token": tok, "Content-Type": "application/json"}
        # Start real JVM test server via agent local API
        r_start = requests.post(f"http://127.0.0.1:{ag_port}/v1/local/start", json={"providers": []}, headers=hdrs, timeout=40)
        assert r_start.status_code == 200 and r_start.json().get("ok"), r_start.text
        mc_pid = int(r_start.json()["ownership"]["mc_pid"])

        # Verify TCP port & runtime inspection
        r_stat = requests.get(f"http://127.0.0.1:{ag_port}/v1/local/status", headers=hdrs, timeout=5)
        st = r_stat.json()
        assert st["runtime"]["running"] is True
        assert st["runtime"]["tcp_port_open"] is True
        assert (srv_dir / "world" / "level.dat").exists()

        # Graceful stop -> pause/resume -> backup -> mutate -> restore into isolated dir
        r_stop = requests.post(f"http://127.0.0.1:{ag_port}/v1/local/stop", json={}, headers=hdrs, timeout=30)
        assert r_stop.status_code == 200 and r_stop.json().get("ok"), r_stop.text

        r_bak = requests.post(f"http://127.0.0.1:{ag_port}/v1/local/backup", json={"mode": "full"}, headers=hdrs, timeout=30)
        assert r_bak.status_code == 200 and r_bak.json().get("ok"), r_bak.text
        bak_archive = Path(r_bak.json()["archive"])
        assert bak_archive.exists()

        # Corrupt level.dat and restore using real backup_manager
        (srv_dir / "world" / "level.dat").write_bytes(b"CORRUPTED")
        res_rest = backup_manager.restore_backup(bak_archive, srv_dir)
        assert res_rest is True
        assert (srv_dir / "world" / "level.dat").read_bytes() == b"LEVEL_DAT_V1"

        # Start again and simulate sudden JVM crash / kill (crash recovery)
        r_start2 = requests.post(f"http://127.0.0.1:{ag_port}/v1/local/start", json={"providers": []}, headers=hdrs, timeout=40)
        assert r_start2.status_code == 200 and r_start2.json().get("ok"), r_start2.text
        mc_pid2 = int(r_start2.json()["ownership"]["mc_pid"])
        assert mc_pid2 != mc_pid or mc_pid2 > 0
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(mc_pid2), "/F", "/T"], check=False, capture_output=True)
        else:
            import signal
            os.kill(mc_pid2, signal.SIGKILL)
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            s_after = requests.get(f"http://127.0.0.1:{ag_port}/v1/local/status", headers=hdrs, timeout=5).json()
            if not s_after["runtime"]["running"]:
                break
            time.sleep(0.15)
        assert s_after["runtime"]["running"] is False

        # Agent must cleanly start again after hard JVM crash
        r_start3 = requests.post(f"http://127.0.0.1:{ag_port}/v1/local/start", json={"providers": []}, headers=hdrs, timeout=40)
        assert r_start3.status_code == 200 and r_start3.json().get("ok"), r_start3.text
        requests.post(f"http://127.0.0.1:{ag_port}/v1/local/stop", json={}, headers=hdrs, timeout=30)
    finally:
        _stop_proc(proc)
