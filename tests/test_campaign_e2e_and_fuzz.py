"""Permanent campaign tests: multi-process handover race, pen-test, fuzzing, wake soak, and network chaos."""
from __future__ import annotations

import concurrent.futures
import io
import json
import os
import random
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from utils import backup_manager, cluster_state, ed25519, s3_client, sync_manifest, wake_proxy

REPO_ROOT = Path(__file__).resolve().parent.parent


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _http_req(method: str, url: str, data: bytes | None = None, headers: dict[str, str] | None = None, timeout: float = 5.0) -> tuple[int, str]:
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")


def test_ed25519_property_roundtrip_and_bitflip_rejection():
    rng = random.Random(20270102)
    for _ in range(12):
        sk, pk = ed25519.generate_keypair()
        msg = rng.randbytes(rng.randint(0, 512))
        sig = ed25519.sign(sk, msg)
        assert ed25519.verify(pk, msg, sig) is True
        # Flip any single bit in signature -> must verify False
        idx = rng.randrange(len(sig))
        bad_sig = bytearray(sig)
        bad_sig[idx] ^= 1 << rng.randrange(8)
        assert ed25519.verify(pk, msg, bytes(bad_sig)) is False
        # Flip any single bit in message (if non-empty) -> must verify False
        if msg:
            mi = rng.randrange(len(msg))
            bad_msg = bytearray(msg)
            bad_msg[mi] ^= 1 << rng.randrange(8)
            assert ed25519.verify(pk, bytes(bad_msg), sig) is False


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "..",
        "../secret",
        "world/../../etc/passwd",
        "/etc/passwd",
        "C:\\Windows\\system32\\config",
        "world\\..\\secret",
        "world/\x00file",
        "world/./file",
    ],
)
def test_sync_manifest_rejects_hostile_paths(bad_path: str):
    with pytest.raises(ValueError):
        sync_manifest.validate_rel_posix(bad_path)


def test_wake_proxy_soak_missing_server_dir_and_hostile_tcp():
    port = _free_port()

    class _IdleMC:
        def is_running(self) -> bool:
            return False

    cfg = {"enabled": False, "wake_on_join": True, "mc_port": port, "wake_mode": "local", "wake_cooldown_seconds": 1}
    mgr = wake_proxy.WakeProxyManager(_IdleMC(), cfg_loader=lambda: cfg)
    try:
        for _ in range(5):
            mgr.resume()
            mgr.suspend()
        mgr.resume()
        for payload in (b"\xff\xff\xff\xff\xff\xff", b"\x01", b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", b""):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
                    if payload:
                        s.sendall(payload)
                    s.recv(64)
            except OSError:
                pass
        assert mgr.status()["listening"] is True
    finally:
        mgr.stop()


def test_worker_js_streaming_body_cap_and_proto_pollution():
    import shutil

    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")

    js = r"""
import { readFileSync } from "node:fs";
const src = readFileSync("cloudflare_worker/worker.js", "utf8");
const patched = src.replace(/^import\s+.*from\s+["']cloudflare:workers["'];\s*$/m, "class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }");
const mod = await import("data:text/javascript;base64," + Buffer.from(patched, "utf8").toString("base64"));
const worker = mod.default;
const { ClusterLockDO } = mod;

// Stream >2MiB chunked body (no Content-Length header) with auth headers present -> must abort 413
const bigStream = new ReadableStream({
  start(ctrl) {
    for (let i = 0; i < 36; i++) ctrl.enqueue(new Uint8Array(64 * 1024));
    ctrl.close();
  }
});
const req = new Request("https://w.example/v1/cluster/c1/state", {
  method: "POST",
  duplex: "half",
  body: bigStream,
  headers: {
    "X-MC-Cluster-TS": String(Math.floor(Date.now() / 1000)),
    "X-MC-Cluster-Nonce": "n-big-1",
    "X-MC-Cluster-Sig": "00".repeat(32),
  },
});
const r413 = await worker.fetch(req, { CLUSTER_SECRET: "secret123", CLUSTER_DO: { getByName: () => ({ fetch: () => { throw new Error("must not hit DO"); } }) } });
if (r413.status !== 413) throw new Error("Expected 413 on streamed oversized body, got " + r413.status);

// Prototype pollution member IDs rejected at DO layer
let saved = null;
const fakeCtx = {
  blockConcurrencyWhile: (fn) => fn(),
  storage: { sql: { exec: (sql, ...args) => {
    if (sql.startsWith("SELECT payload")) return { toArray: () => saved ? [{ payload: saved }] : [] };
    if (sql.startsWith("INSERT OR REPLACE INTO cluster_state")) saved = args[0];
    return { toArray: () => [] };
  }}}
};
const doObj = new ClusterLockDO(fakeCtx, {});
for (const badId of ["__proto__", "constructor", "prototype"]) {
  const rr = await doObj.fetch(new Request("https://do.internal/c1/register-peer", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ node_id: badId, node_name: "bad" }),
  }));
  if (rr.status !== 400) throw new Error(`Expected 400 for ${badId}, got ${rr.status}`);
}
console.log("WORKER_CAMPAIGN_OK");
"""
    res = subprocess.run([node, "--input-type=module", "-e", js], cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
    assert res.returncode == 0 and "WORKER_CAMPAIGN_OK" in res.stdout, res.stdout + "\n" + res.stderr


def test_real_agent_pentest_handover_race_and_restart_persistence(tmp_path: Path):
    secret = "e" * 64
    sk_a, pk_a = ed25519.generate_keypair()
    sk_b, pk_b = ed25519.generate_keypair()
    sk_c, pk_c = ed25519.generate_keypair()
    sk_v, pk_v = ed25519.generate_keypair()
    p_a = _free_port()

    st = tmp_path / "state"
    srv = tmp_path / "srv"
    bkp = tmp_path / "bkp"
    st.mkdir()
    srv.mkdir()
    bkp.mkdir()
    (srv / "world").mkdir()
    (srv / "world" / "level.dat").write_bytes(b"WORLD_E2E")
    (srv / "server.properties").write_text("server-port=25565\nlevel-name=world\n", encoding="utf-8")
    (st / "node_ed25519.json").write_text(
        json.dumps({"node_id": "host-a", "seed_b64u": ed25519.b64u_encode(sk_a), "public_key_b64u": ed25519.b64u_encode(pk_a)}),
        encoding="utf-8",
    )
    (st / "cluster_config.json").write_text(
        json.dumps({
            "enabled": True,
            "cluster_id": "camp-e2e",
            "node_id": "host-a",
            "node_name": "HostA",
            "cluster_secret": secret,
            "server_dir": str(srv),
            "backups_dir": str(bkp),
            "agent_port": p_a,
            "mc_port": 0,
            "wake_on_join": False,
            "cluster_owner": "host-a",
            "admins": ["host-a"],
            "member_permissions": {"viewer": {"can_host": False, "can_backup": False, "can_cleanup": False}},
            "peers": {
                "host-b": {"name": "HostB", "endpoints": ["127.0.0.1:59991"], "port": 59991, "public_key": ed25519.b64u_encode(pk_b)},
                "host-c": {"name": "HostC", "endpoints": ["127.0.0.1:59992"], "port": 59992, "public_key": ed25519.b64u_encode(pk_c)},
                "viewer": {"name": "Viewer", "endpoints": ["127.0.0.1:59993"], "port": 59993, "public_key": ed25519.b64u_encode(pk_v)},
            },
        }),
        encoding="utf-8",
    )
    (st / "cluster_ownership.json").write_text(
        json.dumps({"cluster_id": "camp-e2e", "owner_id": "host-a", "owner_name": "HostA", "mc_state": "stopped", "epoch": 1, "transfer_state": "idle"}),
        encoding="utf-8",
    )

    def _signed(path: str, payload: dict, sender: str, seed: bytes, method: str = "POST") -> tuple[int, str]:
        raw = b"" if method == "GET" else json.dumps(payload).encode("utf-8")
        hdrs = {"Content-Type": "application/json"}
        hdrs.update(cluster_state.sign_cluster_headers(secret, method, path, raw, sender_id=sender, ed25519_seed=seed))
        return _http_req(method, f"http://127.0.0.1:{p_a}{path}", None if method == "GET" else raw, hdrs, timeout=15.0)

    env = dict(os.environ, MC_CLUSTER_STATE_DIR=str(st), MC_AGENT_PORT=str(p_a), MC_AGENT_BIND="127.0.0.1")
    proc = subprocess.Popen([sys.executable, str(REPO_ROOT / "mc_agent.py")], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        tok_p = st / ".mc-local-token"
        for _ in range(100):
            if tok_p.is_file():
                try:
                    c_chk, _ = _http_req("GET", f"http://127.0.0.1:{p_a}/v1/cluster/status", timeout=1.0)
                    if c_chk in (401, 403):
                        break
                except OSError:
                    pass
            time.sleep(0.1)
        tok = tok_p.read_text(encoding="utf-8").strip()

        # Pen-tests: DNS rebind Host, CSRF Origin, restricted viewer sync/file, reserved key
        assert _http_req("GET", f"http://127.0.0.1:{p_a}/v1/local/wake/status", headers={"X-MC-Local-Token": tok, "Host": "evil.example"})[0] == 403
        assert _http_req("GET", f"http://127.0.0.1:{p_a}/v1/local/wake/status", headers={"X-MC-Local-Token": tok, "Origin": "https://evil.example"})[0] == 403
        assert _signed("/v1/cluster/sync/file", {"path": "server.properties"}, "viewer", sk_v)[0] == 403
        # Idle unauthorized sync/file must be rejected (403) until handover/prepare authorizes the peer
        assert _signed("/v1/cluster/sync/file", {"path": "world/level.dat"}, "host-b", sk_b)[0] == 403
        assert _signed("/v1/cluster/handover/prepare", {"requester_id": "host-b", "requester_name": "B", "expected_epoch": 1, "transfer_id": "tid-sf-ok"}, "host-b", sk_b)[0] == 200
        assert _signed("/v1/cluster/sync/file", {"path": "world/level.dat"}, "host-b", sk_b) == (200, "WORLD_E2E")
        assert _signed("/v1/cluster/handover/abort", {"requester_id": "host-b", "transfer_id": "tid-sf-ok"}, "host-b", sk_b)[0] in (200, 404)
        (st / "cluster_ownership.json").write_text(json.dumps({"cluster_id": "e2e-smp", "epoch": 1, "owner_id": "host-a", "owner_name": "A", "mc_state": "stopped", "transfer_state": "idle"}), encoding="utf-8")
        assert _signed("/v1/cluster/perms-sync", {"target_id": "constructor", "permissions": {"can_host": True}}, "host-a", sk_a)[0] == 400

        # Concurrent cross-peer handover prepare race: exactly 1 winner (200) and 1 conflict (409)
        def _prep(pair: tuple[str, bytes]) -> tuple[str, int, str]:
            nid, sk = pair
            code, body = _signed("/v1/cluster/handover/prepare", {"requester_id": nid, "requester_name": nid, "expected_epoch": 1, "transfer_id": f"tid-{nid}"}, nid, sk)
            return nid, code, body

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            res = list(pool.map(_prep, [("host-b", sk_b), ("host-c", sk_c)]))
        assert sorted(r[1] for r in res) == [200, 409], res
        winner, _, wbody = next(r for r in res if r[1] == 200)
        loser = next(r[0] for r in res if r[1] == 409)
        wsk = sk_b if winner == "host-b" else sk_c
        lsk = sk_c if winner == "host-b" else sk_b
        wdata = json.loads(wbody)
        # Loser cannot commit winner's transfer
        assert _signed("/v1/cluster/handover/commit", {"transfer_id": wdata["transfer_id"], "new_owner_id": loser, "new_owner_name": loser, "expected_epoch": 1, "manifest_sha256": wdata["manifest"]["manifest_sha256"]}, loser, lsk)[0] == 409
        # Winner commits -> epoch 2
        assert _signed("/v1/cluster/handover/commit", {"transfer_id": wdata["transfer_id"], "new_owner_id": winner, "new_owner_name": winner, "expected_epoch": 1, "manifest_sha256": wdata["manifest"]["manifest_sha256"]}, winner, wsk)[0] == 200

        # Graceful shutdown & restart persistence check
        assert _http_req("POST", f"http://127.0.0.1:{p_a}/v1/local/agent-shutdown", b"{}", {"Content-Type": "application/json", "X-MC-Local-Token": tok})[0] == 200
        assert proc.wait(timeout=8) == 0

        proc = subprocess.Popen([sys.executable, str(REPO_ROOT / "mc_agent.py")], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        code_re, body_re = 0, ""
        for _ in range(50):
            try:
                code_re, body_re = _signed("/v1/cluster/status", {}, winner, wsk, method="GET")
                if code_re == 200:
                    break
            except OSError:
                pass
            time.sleep(0.1)
        assert code_re == 200
        st_re = json.loads(body_re)
        assert st_re["ownership"]["owner_id"] == winner and st_re["ownership"]["epoch"] == 2
        assert _http_req("POST", f"http://127.0.0.1:{p_a}/v1/local/agent-shutdown", b"{}", {"Content-Type": "application/json", "X-MC-Local-Token": tok})[0] == 200
        assert proc.wait(timeout=8) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_chaos_s3_retry_truncation_and_xml_bomb():
    import requests

    calls = {"flaky": 0}

    class _Chaos(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            if self.path.startswith("/flaky"):
                calls["flaky"] += 1
                if calls["flaky"] == 1:
                    self.send_response(503)
                    self.end_headers()
                    return
                if calls["flaky"] == 2:
                    self.send_response(429)
                    self.end_headers()
                    return
                time.sleep(0.05)
                body = b"<ListBucketResult><Contents><Key>world/level.dat</Key><Size>12</Size></Contents></ListBucketResult>"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/drop"):
                self.send_response(200)
                self.send_header("Content-Length", "100")
                self.end_headers()
                self.wfile.write(b"short")
                self.close_connection = True
                return
            if self.path.startswith("/xmlbomb"):
                body = b'<!DOCTYPE a [<!ENTITY x "boom">]><ListBucketResult><Contents><Key>&x;</Key></Contents></ListBucketResult>'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), _Chaos)
    cport = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        sess = requests.Session()
        base = {"cloud_s3_endpoint": f"http://127.0.0.1:{cport}", "cloud_s3_region": "us-east-1", "cloud_s3_access_key": "K", "cloud_s3_secret_key": "S"}
        out = s3_client.list_objects(sess, dict(base, cloud_s3_bucket="flaky"), "")
        assert "world/level.dat" in out and calls["flaky"] == 3
        with pytest.raises(RuntimeError):
            s3_client.list_objects(sess, dict(base, cloud_s3_bucket="drop"), "")
        with pytest.raises(RuntimeError, match="DTD|invalid XML"):
            s3_client.list_objects(sess, dict(base, cloud_s3_bucket="xmlbomb"), "")
    finally:
        srv.shutdown()
        srv.server_close()


def test_corrupt_state_and_malicious_tar_fail_closed(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(tmp_path / "st"))
    st = tmp_path / "st"
    st.mkdir()
    (st / "cluster_config.json").write_text("{corrupt", encoding="utf-8")
    (st / "cluster_ownership.json").write_text("{corrupt", encoding="utf-8")
    with pytest.raises(cluster_state.CorruptStateError):
        cluster_state.load_cluster_config()
    with pytest.raises(cluster_state.CorruptStateError):
        cluster_state.load_ownership()

    srv = tmp_path / "srv"
    srv.mkdir()
    arc = tmp_path / "bomb.tar.gz"
    import hashlib
    with tarfile.open(arc, "w:gz") as tf:
        ti = tarfile.TarInfo("world/../../escape.txt")
        ti.size = 4
        tf.addfile(ti, io.BytesIO(b"EVIL"))
    h = hashlib.sha256(arc.read_bytes()).hexdigest()
    (tmp_path / f"{arc.name}.sha256").write_text(f"{h}  {arc.name}\n", encoding="utf-8")
    ok, _ = backup_manager.restore_tar_backup(arc, srv)
    assert ok is False
    assert not (tmp_path / "escape.txt").exists()
