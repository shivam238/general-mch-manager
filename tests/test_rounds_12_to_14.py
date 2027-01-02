"""Round 12-14 tests: archive decompression quotas, two-node live flow, revocation, and Worker state-machine fuzz."""
from __future__ import annotations

import errno
import hashlib
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import time
import zipfile
from pathlib import Path
from unittest import mock

import pytest
import requests

from utils import backup_manager, ed25519
from utils.cluster_state import sign_cluster_headers


REPO_ROOT = Path(__file__).resolve().parent.parent


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _node_supports_sqlite() -> bool:
    node = shutil.which("node")
    if not node:
        return False
    r = subprocess.run(
        [node, "--input-type=module", "-e", 'import("node:sqlite").then(() => process.exit(0)).catch(() => process.exit(1))'],
        capture_output=True,
        check=False,
    )
    return r.returncode == 0


# ---------------------------------------------------------------------------
# ROUND 12: Archive decompression quotas & resource exhaustion
# ---------------------------------------------------------------------------

def test_archive_limits_env_parsing_and_invalid_fallbacks(monkeypatch):
    monkeypatch.setenv("PMW_MAX_ARCHIVE_FILES", "bad")
    monkeypatch.setenv("PMW_MAX_ARCHIVE_FILE_BYTES", "-5")
    monkeypatch.setenv("PMW_MAX_ARCHIVE_TOTAL_BYTES", "0")
    monkeypatch.setenv("PMW_MAX_ARCHIVE_RATIO", "nan")
    lim = backup_manager._get_archive_limits()
    assert lim["max_files"] == backup_manager.DEFAULT_MAX_ARCHIVE_FILES
    assert lim["max_file_bytes"] == backup_manager.DEFAULT_MAX_ARCHIVE_FILE_BYTES
    assert lim["max_total_bytes"] == backup_manager.DEFAULT_MAX_ARCHIVE_TOTAL_BYTES
    assert lim["max_ratio"] == backup_manager.DEFAULT_MAX_ARCHIVE_RATIO

    monkeypatch.setenv("PMW_MAX_ARCHIVE_FILES", "42")
    monkeypatch.setenv("PMW_MAX_ARCHIVE_RATIO", "12.5")
    lim2 = backup_manager._get_archive_limits()
    assert lim2["max_files"] == 42
    assert lim2["max_ratio"] == 12.5


def test_zip_bomb_and_excessive_entries_rejected_preserving_world(tmp_path: Path, monkeypatch):
    srv = tmp_path / "srv"
    (srv / "world").mkdir(parents=True)
    (srv / "world" / "level.dat").write_bytes(b"ORIGINAL_WORLD")

    # 1. ZIP bomb (12 MiB of zeros compresses to ~12 KB -> >100x ratio)
    zp = tmp_path / "bomb.zip"
    with zipfile.ZipFile(zp, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.writestr("world/bomb.bin", b"\x00" * (12 * 1024 * 1024))
    monkeypatch.setenv("PMW_RATIO_CHECK_MIN_BYTES", str(1 * 1024 * 1024))
    monkeypatch.setenv("PMW_MAX_ARCHIVE_RATIO", "50")
    assert backup_manager.restore_backup(zp, srv) is False
    assert (srv / "world" / "level.dat").read_bytes() == b"ORIGINAL_WORLD"
    assert not list(srv.glob(".zip-restore-stage-*"))

    # 2. Excessive file count
    zp_many = tmp_path / "many.zip"
    with zipfile.ZipFile(zp_many, "w") as zf:
        for i in range(15):
            zf.writestr(f"world/f{i}.txt", b"ok")
    monkeypatch.setenv("PMW_MAX_ARCHIVE_FILES", "10")
    assert backup_manager.restore_backup(zp_many, srv) is False
    assert (srv / "world" / "level.dat").read_bytes() == b"ORIGINAL_WORLD"


def test_tar_bomb_quotas_and_disk_full_rollback(tmp_path: Path, monkeypatch):
    # 1. TAR ratio bomb rejected cleanly
    arc_bomb = tmp_path / "bomb.tar.gz"
    payload = b"\x00" * (6 * 1024 * 1024)
    with tarfile.open(arc_bomb, "w:gz", compresslevel=9) as tf:
        ti = tarfile.TarInfo("world/bomb.bin")
        ti.size = len(payload)
        tf.addfile(ti, io.BytesIO(payload))
    monkeypatch.setenv("PMW_RATIO_CHECK_MIN_BYTES", str(1 * 1024 * 1024))
    monkeypatch.setenv("PMW_MAX_ARCHIVE_RATIO", "20")
    with pytest.raises(ValueError, match="ratio limit exceeded"):
        backup_manager._extract_tar_to_stage(arc_bomb, tmp_path / "st_bomb")

    # 2. Single-file quota enforced
    monkeypatch.setenv("PMW_MAX_ARCHIVE_RATIO", "10000")
    monkeypatch.setenv("PMW_MAX_ARCHIVE_FILE_BYTES", str(2 * 1024 * 1024))
    with pytest.raises(ValueError, match="single-file"):
        backup_manager._extract_tar_to_stage(arc_bomb, tmp_path / "st_single")

    # 3. Total quota enforced across multiple small files
    arc_tot = tmp_path / "tot.tar.gz"
    with tarfile.open(arc_tot, "w:gz") as tf:
        for i in range(4):
            b = b"x" * 1024
            ti = tarfile.TarInfo(f"world/f{i}.bin")
            ti.size = len(b)
            tf.addfile(ti, io.BytesIO(b))
    monkeypatch.setenv("PMW_MAX_ARCHIVE_FILE_BYTES", str(10 * 1024))
    monkeypatch.setenv("PMW_MAX_ARCHIVE_TOTAL_BYTES", "3000")
    with pytest.raises(ValueError, match="total extracted size"):
        backup_manager._extract_tar_to_stage(arc_tot, tmp_path / "st_tot")

    # 4. Legitimate backup extracts cleanly under default generous limits
    monkeypatch.delenv("PMW_MAX_ARCHIVE_FILE_BYTES", raising=False)
    monkeypatch.delenv("PMW_MAX_ARCHIVE_TOTAL_BYTES", raising=False)
    monkeypatch.delenv("PMW_MAX_ARCHIVE_RATIO", raising=False)
    monkeypatch.delenv("PMW_RATIO_CHECK_MIN_BYTES", raising=False)
    ok_stage = tmp_path / "st_ok"
    backup_manager._extract_tar_to_stage(arc_tot, ok_stage)
    assert (ok_stage / "world" / "f3.bin").stat().st_size == 1024

    # 5. Simulated ENOSPC disk-full mid-extraction aborts cleanly and cleans stage_dir
    srv = tmp_path / "srv_enospc"
    (srv / "world").mkdir(parents=True)
    (srv / "world" / "level.dat").write_bytes(b"KEEP_ME")
    meta = json.dumps({"type": "pre_sync_delta", "backed_up_files": ["world/level.dat"], "newly_added": []}).encode()
    arc_d = tmp_path / "delta.tar.gz"
    with tarfile.open(arc_d, "w:gz") as tf:
        ti_m = tarfile.TarInfo(backup_manager.DELTA_MANIFEST_NAME)
        ti_m.size = len(meta)
        tf.addfile(ti_m, io.BytesIO(meta))
        ti_w = tarfile.TarInfo("world/level.dat")
        ti_w.size = 7
        tf.addfile(ti_w, io.BytesIO(b"NEWDATA"))
    arc_d.with_name(arc_d.name + ".sha256").write_text(
        f"{hashlib.sha256(arc_d.read_bytes()).hexdigest()}  {arc_d.name}\n", encoding="utf-8"
    )
    real_open = open

    def enospc_open(path, mode="r", *a, **kw):
        if "wb" in str(mode) and "level.dat" in str(path):
            raise OSError(errno.ENOSPC, "No space left on device")
        return real_open(path, mode, *a, **kw)

    with mock.patch("builtins.open", side_effect=enospc_open):
        ok_en, msg_en = backup_manager.restore_delta_backup(arc_d, srv)
    assert ok_en is False and "no space left" in msg_en.lower()
    assert (srv / "world" / "level.dat").read_bytes() == b"KEEP_ME"
    assert not list(srv.glob(".mc-delta-restore-stage-*"))


# ---------------------------------------------------------------------------
# ROUND 13: Real two-process owner/host, revocation, disconnect/reconnect & CI
# ---------------------------------------------------------------------------

def test_ci_workflow_uses_node22_so_sqlite_tests_run():
    ci_txt = (REPO_ROOT / ".github" / "workflows" / "cross-platform-ci.yml").read_text(encoding="utf-8")
    assert 'node-version: "22"' in ci_txt
    assert 'node-version: "20"' not in ci_txt


def test_two_process_owner_host_auth_revocation_and_reconnect(tmp_path: Path):
    secret = "z" * 48
    sk_a, pk_a = ed25519.generate_keypair()
    sk_b, pk_b = ed25519.generate_keypair()
    pk_a_b64 = ed25519.b64u_encode(pk_a)
    pk_b_b64 = ed25519.b64u_encode(pk_b)
    port_a, port_b = _free_port(), _free_port()

    def _spawn(name: str, port: int, peers: dict, seed: bytes, pub_b64: str, revoked: list[str] | None = None):
        st = tmp_path / f"st_{name}"
        prof = st / "profiles" / "p"
        srv = tmp_path / f"srv_{name}"
        prof.mkdir(parents=True, exist_ok=True)
        srv.mkdir(parents=True, exist_ok=True)
        (st / "active_profile.txt").write_text("p\n")
        (prof / "cluster_config.json").write_text(json.dumps({
            "enabled": True, "profile_name": "p", "cluster_id": "two-node",
            "node_id": name, "node_name": name, "cluster_owner": "owner-a",
            "admins": ["owner-a"], "cluster_secret": secret, "public_key": pub_b64,
            "os": "linux" if os.name != "nt" else "windows",
            "smp_root": str(tmp_path / f"root_{name}"), "server_dir": str(srv),
            "backups_dir": str(tmp_path / f"bak_{name}"),
            "mc_port": _free_port(), "voicechat_port": _free_port(), "agent_port": port,
            "peers": peers, "revoked_peers": revoked or [],
        }))
        (prof / "cluster_ownership.json").write_text(json.dumps({
            "cluster_id": "two-node", "epoch": 1, "owner_id": "owner-a", "mc_state": "stopped", "history": [],
        }))
        kp = prof / "node_ed25519.json"
        kp.write_text(json.dumps({"seed": ed25519.b64u_encode(seed), "public_key": pub_b64}))
        env = os.environ.copy()
        env["MC_CLUSTER_STATE_DIR"] = str(st)
        env["HOME"] = str(tmp_path / f"home_{name}")
        Path(env["HOME"]).mkdir(exist_ok=True)
        proc = subprocess.Popen(
            [sys.executable, str(REPO_ROOT / "mc_agent.py"), "--state-dir", str(prof), "--port", str(port)],
            cwd=str(REPO_ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        for _ in range(80):
            try:
                if requests.get(f"http://127.0.0.1:{port}/v1/cluster/ping", timeout=0.5).status_code == 200:
                    return proc, prof
            except Exception:
                time.sleep(0.05)
        proc.kill()
        raise RuntimeError(f"Agent {name} failed to start")

    proc_a, prof_a = _spawn("owner-a", port_a, {"host-b": {"name": "B", "endpoints": [f"127.0.0.1:{port_b}"], "port": port_b, "public_key": pk_b_b64}}, sk_a, pk_a_b64)
    proc_b, _prof_b = _spawn("host-b", port_b, {"owner-a": {"name": "A", "endpoints": [f"127.0.0.1:{port_a}"], "port": port_a, "public_key": pk_a_b64}}, sk_b, pk_b_b64)
    try:
        # 1. Both nodes communicate cleanly over HMAC-signed /v1/cluster/status
        hdrs_ab = sign_cluster_headers(secret, "GET", "/v1/cluster/status", b"", sender_id="owner-a")
        r_ab = requests.get(f"http://127.0.0.1:{port_b}/v1/cluster/status", headers=hdrs_ab, timeout=3)
        assert r_ab.status_code == 200 and r_ab.json().get("ok") is True

        # 2. Unsigned / spoofed owner-transfer rejected on host-b (403)
        body_ot = json.dumps({"new_owner": "host-b"}).encode()
        h_ot = sign_cluster_headers(secret, "POST", "/v1/cluster/owner-transfer", body_ot, sender_id="owner-a")
        assert requests.post(f"http://127.0.0.1:{port_b}/v1/cluster/owner-transfer", data=body_ot, headers=h_ot, timeout=3).status_code == 403

        # 3. Disconnect owner-a and confirm fail-closed unreachable, then restart (reconnect)
        proc_a.terminate()
        proc_a.wait(timeout=4)
        with pytest.raises(requests.RequestException):
            requests.get(f"http://127.0.0.1:{port_a}/v1/cluster/ping", timeout=1)
        proc_a, prof_a = _spawn("owner-a", port_a, {"host-b": {"name": "B", "endpoints": [f"127.0.0.1:{port_b}"], "port": port_b, "public_key": pk_b_b64}}, sk_a, pk_a_b64, revoked=["host-b"])
        # 4. Revoked host-b cannot re-join owner-a via /v1/cluster/peer-join (403)
        body_pj = json.dumps({"node_id": "host-b", "name": "B", "endpoints": [f"127.0.0.1:{port_b}"], "port": port_b, "public_key": pk_b_b64}).encode()
        h_pj = sign_cluster_headers(secret, "POST", "/v1/cluster/peer-join", body_pj, sender_id="host-b")
        assert requests.post(f"http://127.0.0.1:{port_a}/v1/cluster/peer-join", data=body_pj, headers=h_pj, timeout=3).status_code == 403
    finally:
        for p in (proc_a, proc_b):
            p.terminate()
            try:
                p.wait(timeout=4)
            except subprocess.TimeoutExpired:
                p.kill()


# ---------------------------------------------------------------------------
# ROUND 14: Deterministic state-machine property test on ClusterLockDO
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not _node_supports_sqlite(), reason="node:sqlite not supported in current Node.js runtime")
def test_round14_worker_state_machine_invariant_fuzz():
    """Fuzz ClusterLockDO with 200 deterministic pseudo-random transitions asserting invariants every step."""
    js = r"""
import { DatabaseSync } from "node:sqlite";
import crypto from "node:crypto";
import fs from "node:fs";

let src = fs.readFileSync("cloudflare_worker/worker.js", "utf8");
src = src.replace('import { DurableObject } from "cloudflare:workers";', 'class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }');
const modUrl = "data:text/javascript;base64," + Buffer.from(src).toString("base64");
const { ClusterLockDO } = await import(modUrl);

const db = new DatabaseSync(":memory:");
const sql = {
  exec(q, ...args) {
    const stmt = db.prepare(q);
    if (/^\s*SELECT/i.test(q)) return { toArray: () => stmt.all(...args) };
    stmt.run(...args);
    return { toArray: () => [] };
  }
};
const d = new ClusterLockDO({ storage: { sql }, blockConcurrencyWhile: (fn) => fn() }, {
  S3_ENDPOINT: "https://s3.invalid", S3_BUCKET: "b", S3_ACCESS_KEY: "ak", S3_SECRET_KEY: "sk"
});

function mkKey() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const raw = publicKey.export({ type: "spki", format: "der" }).subarray(-32);
  return { raw, b64u: Buffer.from(raw).toString("base64url"), sk: privateKey };
}
function signEd(nodeId, action, bodyObj, key) {
  const bs = JSON.stringify(bodyObj);
  const ts = String(Math.floor(Date.now() / 1000));
  const nonce = crypto.randomBytes(12).toString("hex");
  const bh = crypto.createHash("sha256").update(bs).digest("hex");
  const sig = crypto.sign(null, Buffer.from(`${ts}\n${nonce}\n${nodeId}\nPOST\n${action}\n${bh}`), key.sk);
  return { bs, hdrs: { "Content-Type": "application/json", "X-MC-Node-Id": nodeId, "X-MC-Node-Ts": ts, "X-MC-Node-Nonce": nonce, "X-MC-Node-PubKey": key.b64u, "X-MC-Node-Sig": Buffer.from(sig).toString("base64url") } };
}
async function call(action, bodyObj, actor, key, unsigned = false) {
  const { bs, hdrs } = unsigned ? { bs: JSON.stringify(bodyObj), hdrs: { "Content-Type": "application/json" } } : signEd(actor, action, bodyObj, key);
  const r = await d.fetch(new Request(`https://do.internal/sm/${action}`, { method: "POST", headers: hdrs, body: bs }));
  return { status: r.status, data: await r.json() };
}

const keys = { owner: mkKey(), restricted: mkKey(), revoked: mkKey() };
for (const id of Object.keys(keys)) {
  const r = await call("register-peer", { node_id: id, endpoints: ["10.0.0.1:7842"], public_key: keys[id].b64u }, id, keys[id]);
  if (r.status !== 200) throw new Error("init reg fail " + id);
}
await call("set-admins", { requester_id: "owner", admins: ["owner"] }, "owner", keys.owner);
await call("set-permissions", { requester_id: "owner", target_id: "restricted", permissions: { can_host: false, can_cleanup: false, can_recover: false } }, "owner", keys.owner);
await call("remove-peer", { requester_id: "owner", node_id: "revoked" }, "owner", keys.owner);

// Deterministic LCG PRNG
let seed = 1337;
const rand = () => ((seed = (seed * 1664525 + 1013904223) >>> 0) / 0x100000000);
const badIds = ["__proto__", "constructor", "prototype", 123, ""];
const actors = ["owner", "restricted", "revoked"];
const actions = [
  "acquire", "mark-synced", "mark-stopped", "abort-start", "commit-transfer",
  "reserve", "release-reserve", "set-admins", "transfer-owner", "set-permissions",
  "recover", "pin-manifest", "presign", "remove-peer"
];

for (let i = 0; i < 200; i++) {
  const actor = actors[Math.floor(rand() * actors.length)];
  const act = actions[Math.floor(rand() * actions.length)];
  const bad = rand() < 0.15;
  const target = bad ? badIds[Math.floor(rand() * badIds.length)] : "restricted";
  let body = {};
  if (act === "acquire") body = { requester_id: bad ? target : actor, expected_epoch: bad ? true : undefined };
  else if (act === "mark-synced") body = { node_id: bad ? target : actor, manifest_sha256: bad ? "../bad" : "a".repeat(64) };
  else if (act === "mark-stopped" || act === "abort-start" || act === "release-reserve") body = { node_id: bad ? target : actor, lease_id: bad ? "" : "L1" };
  else if (act === "commit-transfer") body = { new_owner_id: bad ? target : actor, manifest_sha256: "b".repeat(64) };
  else if (act === "reserve") body = { requester_id: bad ? target : actor, phase: ["starting", "pushing", "cleanup"][Math.floor(rand() * 3)], lease_id: "L1" };
  else if (act === "set-admins") body = { requester_id: actor, admins: bad ? [target] : ["owner"] };
  else if (act === "transfer-owner") body = { requester_id: actor, new_owner: bad ? "ghost-x" : "owner" };
  else if (act === "set-permissions") body = { requester_id: actor, target_id: target, permissions: { can_host: false } };
  else if (act === "recover") body = { requester_id: actor, confirm_peer_offline: true };
  else if (act === "pin-manifest") body = { requester_id: actor, manifest_sha256: "c".repeat(64) };
  else if (act === "presign") body = { requester_id: actor, expires_s: bad ? true : 120, requests: [{ op: "put", key: "objects/" + "d".repeat(64) }] };
  else if (act === "remove-peer") body = { requester_id: actor, node_id: actor === "owner" ? "owner" : target };

  const r = await call(act, body, actor, keys[actor], bad && rand() < 0.3);
  if (r.status >= 500) throw new Error(`step ${i} ${act} (${actor}) caused 500: ${JSON.stringify(r.data)}`);

  // Security invariants checked after EVERY transition
  const st = (await (await d.fetch(new Request("https://do.internal/sm/state"))).json()).state;
  if (st.cluster_owner !== "owner") throw new Error(`INVARIANT BROKEN step ${i}: cluster_owner became ${st.cluster_owner}`);
  if (st.owner_id === "restricted" || st.owner_id === "revoked") throw new Error(`INVARIANT BROKEN step ${i}: owner_id became ${st.owner_id}`);
  if (st.manifest_sha256 && !/^[0-9a-f]{64}$/.test(st.manifest_sha256)) throw new Error(`INVARIANT BROKEN step ${i}: corrupt manifest_sha256=${st.manifest_sha256}`);
  for (const k of ["__proto__", "constructor", "prototype"]) {
    if (st.admins.includes(k)) throw new Error(`INVARIANT BROKEN step ${i}: reserved key in admins`);
    if (Object.prototype.hasOwnProperty.call(st.member_permissions || {}, k)) throw new Error(`INVARIANT BROKEN step ${i}: reserved key in member_permissions`);
  }
  if (!st.public_keys.owner || st.public_keys.owner !== keys.owner.b64u) throw new Error(`INVARIANT BROKEN step ${i}: owner key lost/replaced`);
}
console.log("ROUND14_SM_FUZZ_200_OK");
"""
    res = subprocess.run(["node", "--input-type=module", "-e", js], cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"{res.stdout}\n{res.stderr}"
    assert "ROUND14_SM_FUZZ_200_OK" in res.stdout


def test_unpinned_owner_admin_impersonation_blocked_p2p(tmp_path: Path, monkeypatch):
    """Block Sharma ji's unpinned-owner impersonation and peer-join key-squatting attacks on P2P."""
    from utils import cluster_api, cluster_state

    prof = tmp_path / "prof"
    prof.mkdir()
    monkeypatch.setattr(cluster_state, "get_cluster_state_dir", lambda: prof)
    monkeypatch.setattr(cluster_api, "get_cluster_state_dir", lambda: prof)
    secret = "s" * 48
    sk_sam, pk_sam = ed25519.generate_keypair()
    pk_sam_b64 = ed25519.b64u_encode(pk_sam)

    # Role-enabled cluster where 'alex' (owner) and 'bob' (admin) have NO pinned public keys yet
    cfg = {
        "enabled": True,
        "cluster_id": "c-legacy",
        "node_id": "victim-host",
        "cluster_owner": "alex",
        "admins": ["alex", "bob"],
        "cluster_secret": secret,
        "peers": {
            "alex": {"name": "Alex", "endpoints": ["10.0.0.1:7842"]},
            "sam": {"name": "Sam", "endpoints": ["10.0.0.2:7842"], "public_key": pk_sam_b64},
        },
    }
    cluster_state.save_cluster_config(cfg)

    class FakeHandler:
        def __init__(self, headers, raw_body):
            self.headers = headers
            self.raw_body = raw_body
            self.resp = None

    monkeypatch.setattr(cluster_api, "_send_json", lambda h, obj, code=200: setattr(h, "resp", (code, obj)))
    monkeypatch.setattr(cluster_api, "_read_raw_body", lambda h: h.raw_body)
    monkeypatch.setattr(cluster_api, "_verify_cluster_auth", lambda *_a, **_kw: (True, cluster_state.load_cluster_config()))

    # 1. Spoofing unpinned owner 'alex' on privileged routes -> MUST fail closed 403
    for path, payload in (
        ("/v1/cluster/owner-transfer", {"new_owner": "sam"}),
        ("/v1/cluster/admins-sync", {"admins": ["alex", "sam"]}),
        ("/v1/cluster/perms-sync", {"target_id": "sam", "permissions": {"can_host": True}}),
        ("/v1/cluster/rotate-secret", {"new_secret": "n" * 48}),
    ):
        raw = json.dumps(payload).encode("utf-8")
        hdrs = sign_cluster_headers(secret, "POST", path, raw, sender_id="alex")
        h = FakeHandler(hdrs, raw)
        assert cluster_api.handle_cluster_post(h, path, None)
        assert h.resp[0] == 403, (path, h.resp)

    # 2. Sam tries to squat unpinned owner 'alex' and admin 'bob' keys via peer-join -> MUST fail 403
    for target_priv in ("alex", "bob"):
        raw_pj = json.dumps({
            "node_id": target_priv,
            "name": target_priv,
            "endpoints": ["10.0.0.9:7842"],
            "port": 7842,
            "public_key": pk_sam_b64,
        }).encode("utf-8")
        hdrs_pj = sign_cluster_headers(secret, "POST", "/v1/cluster/peer-join", raw_pj, sender_id=target_priv, ed25519_seed=sk_sam)
        h_pj = FakeHandler(hdrs_pj, raw_pj)
        assert cluster_api.handle_cluster_post(h_pj, "/v1/cluster/peer-join", None)
        assert h_pj.resp[0] == 403, (target_priv, h_pj.resp)
    after = cluster_state.load_cluster_config()
    assert after["cluster_owner"] == "alex"
    assert not after["peers"]["alex"].get("public_key")


@pytest.mark.skipif(not _node_supports_sqlite(), reason="node:sqlite not supported in current Node.js runtime")
def test_unpinned_owner_admin_impersonation_blocked_worker():
    """Block unpinned owner/admin spoofing and self-registration key squatting on Worker ClusterLockDO."""
    js = r"""
import { DatabaseSync } from "node:sqlite";
import crypto from "node:crypto";
import fs from "node:fs";

let src = fs.readFileSync("cloudflare_worker/worker.js", "utf8");
src = src.replace('import { DurableObject } from "cloudflare:workers";', 'class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }');
const modUrl = "data:text/javascript;base64," + Buffer.from(src).toString("base64");
const { ClusterLockDO } = await import(modUrl);

const db = new DatabaseSync(":memory:");
const sql = {
  exec(q, ...args) {
    const stmt = db.prepare(q);
    if (/^\s*SELECT/i.test(q)) return { toArray: () => stmt.all(...args) };
    stmt.run(...args);
    return { toArray: () => [] };
  }
};
const d = new ClusterLockDO({ storage: { sql }, blockConcurrencyWhile: (fn) => fn() }, {});
async function post(action, body, hdrs = {}) {
  const r = await d.fetch(new Request(`https://do.internal/leg/${action}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...hdrs },
    body: JSON.stringify(body),
  }));
  return { status: r.status, data: await r.json() };
}

// Bootstrap legacy roles with NO pinned Ed25519 keys
await post("register-peer", { node_id: "alex", endpoints: ["10.0.0.1:7842"] });
await post("register-peer", { node_id: "sam", endpoints: ["10.0.0.2:7842"] });
let r = await post("set-admins", { requester_id: "alex", admins: ["alex", "bob"] });
if (r.status !== 200) throw new Error("bootstrap set-admins failed");

// 1. Unsigned/unpinned privileged actions MUST return 403
for (const [act, body] of [
  ["transfer-owner", { requester_id: "alex", new_owner: "sam" }],
  ["set-admins", { requester_id: "alex", admins: ["alex", "sam"] }],
  ["set-permissions", { requester_id: "alex", target_id: "sam", permissions: { can_host: true } }],
  ["pin-manifest", { requester_id: "alex", manifest_sha256: "a".repeat(64) }],
]) {
  const res = await post(act, body);
  if (res.status !== 403) throw new Error(`expected 403 unpinned ${act}, got ${res.status}`);
}

// 2. Self-registering an unpinned key for existing owner 'alex' OR admin 'bob' MUST return 403
const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
const pkB64 = Buffer.from(publicKey.export({ type: "spki", format: "der" }).subarray(-32)).toString("base64url");
for (const privId of ["alex", "bob"]) {
  const body = { node_id: privId, endpoints: ["10.0.0.9:7842"], public_key: pkB64 };
  const bs = JSON.stringify(body);
  const ts = String(Math.floor(Date.now() / 1000));
  const nonce = crypto.randomBytes(12).toString("hex");
  const bh = crypto.createHash("sha256").update(bs).digest("hex");
  const sig = crypto.sign(null, Buffer.from(`${ts}\n${nonce}\n${privId}\nPOST\nregister-peer\n${bh}`), privateKey);
  const res = await post("register-peer", body, {
    "X-MC-Node-Id": privId, "X-MC-Node-Ts": ts, "X-MC-Node-Nonce": nonce,
    "X-MC-Node-PubKey": pkB64, "X-MC-Node-Sig": Buffer.from(sig).toString("base64url"),
  });
  if (res.status !== 403) throw new Error(`expected 403 squatting ${privId}, got ${res.status}`);
}
console.log("WORKER_UNPINNED_BLOCK_OK");
"""
    res = subprocess.run(["node", "--input-type=module", "-e", js], cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"{res.stdout}\n{res.stderr}"
    assert "WORKER_UNPINNED_BLOCK_OK" in res.stdout


def test_handover_can_host_bypass_blocked_and_trust_owner_pins(tmp_path: Path, monkeypatch, capsys):
    """Handover rejects unpinned/ghost/empty identities when roles are active; trust-owner pins cleanly."""
    import mc_cli
    from utils import cluster_api, cluster_state

    st_dir = tmp_path / "state"
    st_dir.mkdir(parents=True)
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(st_dir))
    monkeypatch.setenv("MC_BASE_STATE_DIR", str(tmp_path / "base"))

    secret = "h" * 48
    sk_alex, pk_alex = ed25519.generate_keypair()
    sk_sam, pk_sam = ed25519.generate_keypair()
    pk_alex_b64 = ed25519.b64u_encode(pk_alex)
    pk_sam_b64 = ed25519.b64u_encode(pk_sam)

    cfg = {
        "enabled": True,
        "cluster_id": "ho-pin-test",
        "node_id": "host-srv",
        "node_name": "HostSrv",
        "cluster_owner": "alex",
        "admins": ["alex"],
        "member_permissions": {"sam": {"can_host": False}},
        "cluster_secret": secret,
        "server_dir": str(tmp_path / "srv"),
        "backups_dir": str(tmp_path / "bkps"),
        "peers": {
            "alex": {"name": "Alex", "endpoints": ["10.0.0.1:7842"], "port": 7842},
            "sam": {"name": "Sam", "endpoints": ["10.0.0.2:7842"], "port": 7842, "public_key": pk_sam_b64},
        },
    }
    cluster_state.save_cluster_config(cfg)

    class FakeHandler:
        def __init__(self, headers, raw_body):
            self.headers = headers
            self.raw_body = raw_body
            self.resp = None

    monkeypatch.setattr(cluster_api, "_send_json", lambda h, obj, code=200: setattr(h, "resp", (code, obj)))
    monkeypatch.setattr(cluster_api, "_read_raw_body", lambda h: h.raw_body)
    monkeypatch.setattr(cluster_api, "_verify_cluster_auth", lambda *_a, **_kw: (True, cluster_state.load_cluster_config()))

    # Restricted sam, unpinned alex, unknown ghost, and empty identity ALL rejected 403 across handover routes
    for path in ("/v1/cluster/handover/prepare", "/v1/cluster/handover/commit", "/v1/cluster/handover/abort"):
        for actor, seed, payload in (
            ("sam", sk_sam, {"requester_id": "sam"}),
            ("alex", None, {"requester_id": "alex"}),
            ("ghost", None, {"requester_id": "ghost"}),
            ("", None, {}),
        ):
            raw = json.dumps(payload).encode("utf-8")
            hdrs = sign_cluster_headers(secret, "POST", path, raw, sender_id=actor, ed25519_seed=seed)
            h = FakeHandler(hdrs, raw)
            assert cluster_api.handle_cluster_post(h, path, None)
            assert h.resp[0] == 403, (path, actor, h.resp)

    # `mcserver trust-owner` (no args) displays own key + owner UNPINNED status
    assert mc_cli.main(["trust-owner"]) == 0
    out0 = capsys.readouterr().out
    assert "Your Ed25519 Key:" in out0
    assert "UNPINNED" in out0

    # Invalid keys, self, and reserved prototype IDs rejected cleanly
    assert mc_cli.main(["trust-owner", "not-a-valid-key"]) == 1
    assert mc_cli.main(["trust-owner", "host-srv", pk_alex_b64]) == 1
    assert mc_cli.main(["trust-key", "constructor", pk_alex_b64]) == 1
    assert mc_cli.main(["trust-key", "__proto__", pk_alex_b64]) == 1

    # Single-arg `trust-owner <pk>` pins Cluster Owner 'alex' and preserves endpoints
    assert mc_cli.main(["trust-owner", pk_alex_b64]) == 0
    updated = cluster_state.load_cluster_config()
    assert updated["peers"]["alex"]["public_key"] == pk_alex_b64
    assert updated["peers"]["alex"]["endpoints"] == ["10.0.0.1:7842"]

    # Refuses silent overwrite with different key unless --replace is passed
    _, pk_other = ed25519.generate_keypair()
    pk_other_b64 = ed25519.b64u_encode(pk_other)
    assert mc_cli.main(["trust-owner", pk_other_b64]) == 1
    assert cluster_state.load_cluster_config()["peers"]["alex"]["public_key"] == pk_alex_b64
    assert mc_cli.main(["trust-owner", pk_other_b64, "--replace"]) == 0
    assert cluster_state.load_cluster_config()["peers"]["alex"]["public_key"] == pk_other_b64
    # Restore alex's real key and verify signed handover caller now passes
    assert mc_cli.main(["trust-owner", pk_alex_b64, "--replace"]) == 0

    raw_ok = json.dumps({"requester_id": "alex"}).encode("utf-8")
    h_ok = FakeHandler(
        sign_cluster_headers(secret, "POST", "/v1/cluster/handover/prepare", raw_ok, sender_id="alex", ed25519_seed=sk_alex),
        raw_ok,
    )
    ok_ho, _ = cluster_api._verify_handover_caller(h_ok, "/v1/cluster/handover/prepare", raw_ok, {"requester_id": "alex"})
    assert ok_ho is True

    # `mcserver peers` displays self key + fingerprint + peer pin status
    capsys.readouterr()
    assert mc_cli.main(["peers"]) == 0
    out_peers = capsys.readouterr().out
    assert "Ed25519 key:" in out_peers
    assert ed25519.public_key_fingerprint(pk_alex_b64) in out_peers
    assert "[OWNER]" in out_peers

    # `mcserver trust-key <member> <pk>` pins a non-owner member cleanly
    _, pk_new = ed25519.generate_keypair()
    pk_new_b64 = ed25519.b64u_encode(pk_new)
    assert mc_cli.main(["trust-key", "carol", pk_new_b64]) == 0
    assert cluster_state.load_cluster_config()["peers"]["carol"]["public_key"] == pk_new_b64


@pytest.mark.skipif(not _node_supports_sqlite(), reason="node:sqlite not supported in current Node.js runtime")
def test_worker_can_host_unpinned_and_ghost_blocked():
    """Worker lock/sync routes reject unpinned, ghost, and unsigned identities when roles are active."""
    js = r"""
import { DatabaseSync } from "node:sqlite";
import crypto from "node:crypto";
import fs from "node:fs";

let src = fs.readFileSync("cloudflare_worker/worker.js", "utf8");
src = src.replace('import { DurableObject } from "cloudflare:workers";', 'class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }');
const modUrl = "data:text/javascript;base64," + Buffer.from(src).toString("base64");
const { ClusterLockDO } = await import(modUrl);

const db = new DatabaseSync(":memory:");
const sql = {
  exec(q, ...args) {
    const stmt = db.prepare(q);
    if (/^\s*SELECT/i.test(q)) return { toArray: () => stmt.all(...args) };
    stmt.run(...args);
    return { toArray: () => [] };
  }
};
const d = new ClusterLockDO({ storage: { sql }, blockConcurrencyWhile: (fn) => fn() }, {});
function mkKey() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  return { sk: privateKey, pk: Buffer.from(publicKey.export({ type: "spki", format: "der" }).subarray(-32)).toString("base64url") };
}
function sign(id, action, bodyStr, key) {
  const ts = String(Math.floor(Date.now() / 1000));
  const nonce = crypto.randomBytes(12).toString("hex");
  const bh = crypto.createHash("sha256").update(bodyStr).digest("hex");
  const sig = crypto.sign(null, Buffer.from(`${ts}\n${nonce}\n${id}\nPOST\n${action}\n${bh}`), key.sk);
  return { "X-MC-Node-Id": id, "X-MC-Node-Ts": ts, "X-MC-Node-Nonce": nonce, "X-MC-Node-PubKey": key.pk, "X-MC-Node-Sig": Buffer.from(sig).toString("base64url") };
}
async function post(action, body, hdrs = {}) {
  const r = await d.fetch(new Request(`https://do.internal/wpin/${action}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...hdrs },
    body: JSON.stringify(body),
  }));
  return { status: r.status, data: await r.json() };
}
const kSam = mkKey();
const kBob = mkKey();
// Legacy unpinned owner alex + pinned sam (can_host=false) + pinned bob (can_host=true)
await post("register-peer", { node_id: "alex", endpoints: ["10.0.0.1:7842"] });
let b = { node_id: "sam", endpoints: ["10.0.0.2:7842"], public_key: kSam.pk };
await post("register-peer", b, sign("sam", "register-peer", JSON.stringify(b), kSam));
b = { node_id: "bob", endpoints: ["10.0.0.3:7842"], public_key: kBob.pk };
await post("register-peer", b, sign("bob", "register-peer", JSON.stringify(b), kBob));
await post("set-admins", { requester_id: "alex", admins: ["alex"] });

// Unpinned 'alex' & unknown 'ghost' MUST return 403 on all lock/sync routes
for (const actor of ["alex", "ghost"]) {
  for (const [act, body] of [
    ["acquire", { requester_id: actor }],
    ["reserve", { requester_id: actor, phase: "starting" }],
    ["reserve", { requester_id: actor, phase: "pushing" }],
    ["mark-synced", { node_id: actor, manifest_sha256: "a".repeat(64) }],
    ["commit-transfer", { new_owner_id: actor }],
    ["abort-start", { node_id: actor }],
    ["mark-stopped", { node_id: actor }],
  ]) {
    const res = await post(act, body);
    if (res.status !== 403) throw new Error(`expected 403 unpinned/ghost ${actor} ${act}, got ${res.status}`);
  }
}

// Pinned 'bob' CAN acquire -> mark-synced -> reserve -> commit-transfer cleanly (200)
b = { requester_id: "bob" };
if ((await post("acquire", b, sign("bob", "acquire", JSON.stringify(b), kBob))).status !== 200) throw new Error("bob acquire failed");
b = { node_id: "bob" };
if ((await post("mark-stopped", b, sign("bob", "mark-stopped", JSON.stringify(b), kBob))).status !== 200) throw new Error("bob mark-stopped failed");
b = { node_id: "bob", manifest_sha256: "b".repeat(64) };
if ((await post("mark-synced", b, sign("bob", "mark-synced", JSON.stringify(b), kBob))).status !== 200) throw new Error("bob mark-synced failed");
b = { requester_id: "bob", phase: "starting", lease_id: "l-bob" };
if ((await post("reserve", b, sign("bob", "reserve", JSON.stringify(b), kBob))).status !== 200) throw new Error("bob reserve failed");
b = { new_owner_id: "bob" };
if ((await post("commit-transfer", b, sign("bob", "commit-transfer", JSON.stringify(b), kBob))).status !== 200) throw new Error("bob commit-transfer failed");
console.log("WORKER_CAN_HOST_PIN_OK");
"""
    res = subprocess.run(["node", "--input-type=module", "-e", js], cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"{res.stdout}\n{res.stderr}"
    assert "WORKER_CAN_HOST_PIN_OK" in res.stdout


@pytest.mark.skipif(not _node_supports_sqlite(), reason="node:sqlite not supported in current Node.js runtime")
def test_kicked_member_cannot_rejoin_under_new_id_and_invite_grant_matrix(tmp_path: Path, monkeypatch):
    """Kicked member with old CLUSTER_SECRET cannot rejoin as a new ID; one-time signed invite grants work cleanly."""
    import base64
    import re
    import mc_cli
    from utils import cluster_state

    # 1. Verify Worker DO blocks friend-again, forged/expired/wrong-target/replayed grants, and default-deny _canHost
    js = r"""
import { DatabaseSync } from "node:sqlite";
import crypto from "node:crypto";
import fs from "node:fs";

let src = fs.readFileSync("cloudflare_worker/worker.js", "utf8");
src = src.replace('import { DurableObject } from "cloudflare:workers";', 'class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }');
const modUrl = "data:text/javascript;base64," + Buffer.from(src).toString("base64");
const { ClusterLockDO } = await import(modUrl);

const db = new DatabaseSync(":memory:");
const sql = {
  exec(q, ...args) {
    const stmt = db.prepare(q);
    if (/^\s*SELECT/i.test(q)) return { toArray: () => stmt.all(...args) };
    stmt.run(...args);
    return { toArray: () => [] };
  }
};
const d = new ClusterLockDO({ storage: { sql }, blockConcurrencyWhile: (fn) => fn() }, {});
function mkKey() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  return { sk: privateKey, pk: Buffer.from(publicKey.export({ type: "spki", format: "der" }).subarray(-32)).toString("base64url") };
}
function signReq(id, action, bodyStr, key) {
  const ts = String(Math.floor(Date.now() / 1000));
  const nonce = crypto.randomBytes(12).toString("hex");
  const bh = crypto.createHash("sha256").update(bodyStr).digest("hex");
  const sig = crypto.sign(null, Buffer.from(`${ts}\n${nonce}\n${id}\nPOST\n${action}\n${bh}`), key.sk);
  return { "X-MC-Node-Id": id, "X-MC-Node-Ts": ts, "X-MC-Node-Nonce": nonce, "X-MC-Node-PubKey": key.pk, "X-MC-Node-Sig": Buffer.from(sig).toString("base64url") };
}
function mkGrant(issuerId, issuerKey, { clusterId = "c1", targetId = "", expOffset = 3600, gid = "" } = {}) {
  const grantId = gid || crypto.randomBytes(12).toString("hex");
  const exp = Math.floor(Date.now() / 1000) + expOffset;
  const sig = crypto.sign(null, Buffer.from(`INVITE\n${clusterId}\n${issuerId}\n${targetId}\n${grantId}\n${exp}`), issuerKey.sk);
  return { grant_id: grantId, cluster_id: clusterId, issuer_id: issuerId, target_node_id: targetId, exp, sig: Buffer.from(sig).toString("base64url") };
}
async function post(action, body, hdrs = {}) {
  const r = await d.fetch(new Request(`https://do.internal/c1/${action}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...hdrs },
    body: JSON.stringify(body),
  }));
  return { status: r.status, data: await r.json() };
}

const kOwner = mkKey();
const kFriend = mkKey();
const kAgain = mkKey();
const kPal = mkKey();

// Bootstrap owner
let b = { node_id: "owner-a", admins: ["owner-a"], cluster_owner: "owner-a", public_key: kOwner.pk };
if ((await post("register-peer", b, signReq("owner-a", "register-peer", JSON.stringify(b), kOwner))).status !== 200) throw new Error("owner bootstrap failed");

// Uninvited new member rejected (403)
b = { node_id: "friend", public_key: kFriend.pk };
if ((await post("register-peer", b, signReq("friend", "register-peer", JSON.stringify(b), kFriend))).status !== 403) throw new Error("uninvited friend allowed");

// Friend joins with valid owner-signed invite grant (200)
const gFriend = mkGrant("owner-a", kOwner, { targetId: "friend" });
b = { node_id: "friend", public_key: kFriend.pk, invite_grant: gFriend };
if ((await post("register-peer", b, signReq("friend", "register-peer", JSON.stringify(b), kFriend))).status !== 200) throw new Error("invited friend failed");

// Owner kicks friend
b = { requester_id: "owner-a", node_id: "friend" };
if ((await post("remove-peer", b, signReq("owner-a", "remove-peer", JSON.stringify(b), kOwner))).status !== 200) throw new Error("kick friend failed");

// 1. Old ID -> 403
b = { node_id: "friend", public_key: kFriend.pk };
if ((await post("register-peer", b, signReq("friend", "register-peer", JSON.stringify(b), kFriend))).status !== 403) throw new Error("revoked friend rejoined");

// 2. New ID 'friend-again' with NO grant -> 403 (Sharma ji PoC!)
b = { node_id: "friend-again", public_key: kAgain.pk };
if ((await post("register-peer", b, signReq("friend-again", "register-peer", JSON.stringify(b), kAgain))).status !== 403) throw new Error("friend-again bypassed revocation!");

// 3. New ID with self-forged, expired, wrong-cluster, wrong-target, or replayed grant -> 403
for (const [label, g] of [
  ["forged", mkGrant("owner-a", kAgain, { targetId: "friend-again" })],
  ["expired", mkGrant("owner-a", kOwner, { targetId: "friend-again", expOffset: -10 })],
  ["wrong_cluster", mkGrant("owner-a", kOwner, { clusterId: "other", targetId: "friend-again" })],
  ["wrong_target", mkGrant("owner-a", kOwner, { targetId: "someone-else" })],
  ["replayed", gFriend],
]) {
  b = { node_id: "friend-again", public_key: kAgain.pk, invite_grant: g };
  const res = await post("register-peer", b, signReq("friend-again", "register-peer", JSON.stringify(b), kAgain));
  if (res.status !== 403) throw new Error(`expected 403 for ${label} grant, got ${res.status}`);
}

// 4. Non-member 'friend-again' cannot presign or acquire (default-deny _canHost)
b = { requester_id: "friend-again", op: "list", prefix: "objects/" };
if ((await post("presign", b, signReq("friend-again", "presign", JSON.stringify(b), kAgain))).status !== 403) throw new Error("friend-again presign allowed");
b = { requester_id: "friend-again" };
if ((await post("acquire", b, signReq("friend-again", "acquire", JSON.stringify(b), kAgain))).status !== 403) throw new Error("friend-again acquire allowed");

// 5. Failed self-signature does NOT burn valid universal invite grant
const gPal = mkGrant("owner-a", kOwner);
b = { node_id: "new-pal", public_key: kPal.pk, invite_grant: gPal };
if ((await post("register-peer", b, signReq("new-pal", "register-peer", JSON.stringify(b), kAgain))).status !== 403) throw new Error("bad self-sig allowed");
// Real owner of kPal succeeds (200), then reuse as 'friend-again' fails (403)
if ((await post("register-peer", b, signReq("new-pal", "register-peer", JSON.stringify(b), kPal))).status !== 200) throw new Error("valid invite should still work after failed self-sig");
b = { node_id: "friend-again", public_key: kAgain.pk, invite_grant: gPal };
if ((await post("register-peer", b, signReq("friend-again", "register-peer", JSON.stringify(b), kAgain))).status !== 403) throw new Error("reused universal invite allowed");

console.log("INVITE_GRANT_REJOIN_BLOCK_OK");
"""
    res = subprocess.run(["node", "--input-type=module", "-e", js], cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"{res.stdout}\n{res.stderr}"
    assert "INVITE_GRANT_REJOIN_BLOCK_OK" in res.stdout

    # 2. Verify Python cmd_pair_init embeds signed invite_grant and cmd_pair_join forwards it to register_cloud_peer
    owner_dir = tmp_path / "owner_st"
    friend_dir = tmp_path / "friend_st"
    srv = tmp_path / "srv"
    srv.mkdir()
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(owner_dir))
    monkeypatch.setenv("MC_BASE_STATE_DIR", str(tmp_path / "base"))
    monkeypatch.setenv("MC_SKIP_ENSURE_AGENT", "1")
    cluster_state.save_cluster_config({
        "enabled": False,
        "node_id": "owner-a",
        "node_name": "OwnerA",
        "server_dir": str(srv),
        "backups_dir": str(tmp_path / "bak"),
        "cloud_coordinator_url": "https://coord.test",
        "cloud_auth_mode": "presign",
        "cloud_storage_type": "presign",
    })
    printed: list[str] = []
    with mock.patch.object(mc_cli, "collect_tailscale_info", return_value={"ip": "100.64.0.1", "connected": True}), \
         mock.patch("utils.cloud_sync.register_cloud_peer", return_value=(True, "ok", {})), \
         mock.patch("utils.cloud_sync.fetch_cloud_capabilities", return_value=(True, "ok", {"cloud_presign": True})), \
         mock.patch("builtins.print", side_effect=lambda *a, **_k: printed.append(" ".join(str(x) for x in a))):
        assert mc_cli.main(["pair-init", "--invite"]) == 0
    m_tok = re.search(r"MCHOST-PAIR-v1:[A-Za-z0-9_=-]+", "\n".join(printed))
    assert m_tok is not None
    tok = m_tok.group(0)
    tok_data = json.loads(base64.urlsafe_b64decode(tok.split("MCHOST-PAIR-v1:", 1)[1].encode("ascii")).decode("utf-8"))
    assert isinstance(tok_data.get("invite_grant"), dict) and tok_data["invite_grant"]["issuer_id"] == "owner-a"

    captured_grants: list[dict | None] = []
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(friend_dir))
    def fake_reg(_cfg, **kw):
        captured_grants.append(kw.get("invite_grant"))
        return True, "ok", {}
    with mock.patch.object(mc_cli, "collect_tailscale_info", return_value={"ip": "100.64.0.2", "connected": True}), \
         mock.patch.object(mc_cli, "register_cloud_peer", side_effect=fake_reg), \
         mock.patch("utils.cli_pairing.announce_self_to_peers", return_value=[]):
        assert mc_cli.main(["pair-join", tok, "--my-id", "pal-1", "--smp-root", str(tmp_path / "pal_smp")]) == 0
    assert len(captured_grants) == 1 and captured_grants[0] == tok_data["invite_grant"]


def test_pair_join_fails_loudly_on_worker_rejection_and_pair_init_skips_revoked(tmp_path: Path, monkeypatch, capsys):
    """pair-join returns exit 1 on Worker rejection; pair-init never silently re-registers revoked peers."""
    import base64
    import re
    import mc_cli
    from utils import cluster_state

    owner_dir = tmp_path / "owner_st"
    friend_dir = tmp_path / "friend_st"
    srv = tmp_path / "srv"
    srv.mkdir()
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(owner_dir))
    monkeypatch.setenv("MC_BASE_STATE_DIR", str(tmp_path / "base"))
    monkeypatch.setenv("MC_SKIP_ENSURE_AGENT", "1")
    cluster_state.save_cluster_config({
        "enabled": True,
        "cluster_id": "c-rev-skip",
        "cluster_secret": "s" * 48,
        "node_id": "owner-a",
        "node_name": "OwnerA",
        "cluster_owner": "owner-a",
        "admins": ["owner-a"],
        "server_dir": str(srv),
        "backups_dir": str(tmp_path / "bak"),
        "cloud_coordinator_url": "https://coord.test",
        "cloud_auth_mode": "presign",
        "cloud_storage_type": "presign",
        "peers": {
            "kicked-x": {"name": "KickedX", "endpoints": ["100.64.0.9:7842"], "port": 7842},
            "good-y": {"name": "GoodY", "endpoints": ["100.64.0.3:7842"], "port": 7842},
        },
    })

    reg_calls: list[str] = []
    printed: list[str] = []
    with mock.patch.object(mc_cli, "collect_tailscale_info", return_value={"ip": "100.64.0.1", "connected": True}), \
         mock.patch.object(mc_cli, "fetch_cloud_state", return_value=(True, "ok", {"revoked_peers": ["kicked-x"]})), \
         mock.patch.object(mc_cli, "register_cloud_peer", side_effect=lambda _c, **kw: (reg_calls.append(kw["node_id"]) or (True, "ok", {}))), \
         mock.patch.object(mc_cli, "fetch_cloud_capabilities", return_value=(True, "ok", {"cloud_presign": True})), \
         mock.patch("builtins.print", side_effect=lambda *a, **_k: printed.append(" ".join(str(x) for x in a))):
        assert mc_cli.main(["pair-init", "--invite"]) == 0

    assert "kicked-x" not in reg_calls
    assert "good-y" in reg_calls
    out_init = "\n".join(printed)
    assert "Single-use invite" in out_init and "24h" in out_init
    m_tok = re.search(r"MCHOST-PAIR-v1:[A-Za-z0-9_=-]+", out_init)
    assert m_tok is not None
    tok = m_tok.group(0)
    tok_data = json.loads(base64.urlsafe_b64decode(tok.split("MCHOST-PAIR-v1:", 1)[1].encode("ascii")).decode("utf-8"))
    assert "kicked-x" not in (tok_data.get("all_peers") or {})

    # If cloud state fetch fails, pair-init must NOT re-register stale existing peers (only self)
    reg_calls.clear()
    with mock.patch.object(mc_cli, "collect_tailscale_info", return_value={"ip": "100.64.0.1", "connected": True}), \
         mock.patch.object(mc_cli, "fetch_cloud_state", return_value=(False, "offline", {})), \
         mock.patch.object(mc_cli, "register_cloud_peer", side_effect=lambda _c, **kw: (reg_calls.append(kw["node_id"]) or (True, "ok", {}))), \
         mock.patch.object(mc_cli, "fetch_cloud_capabilities", return_value=(True, "ok", {"cloud_presign": True})):
        assert mc_cli.main(["pair-init", "--invite"]) == 0
    assert reg_calls == ["owner-a"]

    # pair-join must fail loudly (exit 1) when Worker rejects registration (e.g. reused invite grant)
    capsys.readouterr()
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(friend_dir))
    with mock.patch.object(mc_cli, "collect_tailscale_info", return_value={"ip": "100.64.0.5", "connected": True}), \
         mock.patch.object(mc_cli, "register_cloud_peer", return_value=(False, "Invite grant has already been used", {})), \
         mock.patch("utils.cli_pairing.announce_self_to_peers", return_value=[]):
        rc = mc_cli.main(["pair-join", tok, "--my-id", "pal-2", "--smp-root", str(tmp_path / "pal2_smp")])
    captured = capsys.readouterr()
    assert rc == 1
    assert "Invite grant has already been used" in captured.err
    assert "PAIRING COMPLETE" not in captured.out


def test_apply_staged_sync_refuses_stale_plan_after_recovery_and_cloud_pull_recovers_first(tmp_path: Path, monkeypatch):
    """If an interrupted sync journal exists, apply_staged_sync refuses a stale plan; pull recovers before planning."""
    from utils import cloud_sync, sync_manifest

    srv = tmp_path / "srv"
    (srv / "world").mkdir(parents=True)
    # Simulate a half-swapped directory with an active .apply-journal.json
    rb_dir = srv / ".mc-sync-rollback" / "prev-crash"
    (rb_dir / "world").mkdir(parents=True)
    (rb_dir / "world" / "level.dat").write_bytes(b"PRE_CRASH")
    (srv / "world" / "level.dat").write_bytes(b"HALF_SWAPPED")
    (srv / "world" / "new_partial.txt").write_bytes(b"PARTIAL")
    (rb_dir / sync_manifest.SYNC_JOURNAL_FILENAME).write_text(
        json.dumps({"transfer_id": "prev-crash", "new_files": ["world/new_partial.txt"], "to_delete": [], "renames": []}),
        encoding="utf-8",
    )

    # 1. Direct apply_staged_sync must recover AND refuse applying the caller's stale plan
    remote_m = sync_manifest.build_manifest(srv)
    stale_plan = sync_manifest.compute_sync_plan(remote_m, srv)
    ok_a, msg_a = sync_manifest.apply_staged_sync(srv, "next-tx", remote_m, stale_plan)
    assert ok_a is False
    assert "Retry sync" in msg_a
    assert (srv / "world" / "level.dat").read_bytes() == b"PRE_CRASH"
    assert not (srv / "world" / "new_partial.txt").exists()
    assert not rb_dir.exists()

    # 2. pull_server_from_cloud recovers BEFORE compute_sync_plan (no early-return leaving dirty journal)
    (rb_dir / "world").mkdir(parents=True)
    (rb_dir / "world" / "level.dat").write_bytes(b"OLD_WORLD")
    (srv / "world" / "level.dat").write_bytes(b"CRASHED_TARGET")
    (rb_dir / sync_manifest.SYNC_JOURNAL_FILENAME).write_text(
        json.dumps({"transfer_id": "prev-crash", "new_files": [], "to_delete": [], "renames": []}),
        encoding="utf-8",
    )
    # Build target manifest representing the crashed-target content so a buggy pre-recovery plan sees 0 delta
    target_m = sync_manifest.build_manifest(srv)
    target_sha = target_m["manifest_sha256"]
    cfg = {
        "enabled": True,
        "cluster_id": "c-rec",
        "cluster_secret": "s" * 48,
        "node_id": "n1",
        "node_name": "N1",
        "server_dir": str(srv),
        "backups_dir": str(tmp_path / "bak"),
        "cloud_coordinator_url": "https://coord.test",
        "cloud_blob_sas_url": "https://acct.blob.core.windows.net/cont?sv=1&sig=fake",
        "cloud_storage_type": "azure",
    }
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(tmp_path / "st"))
    (tmp_path / "st").mkdir(parents=True, exist_ok=True)
    events: list[str] = []
    real_rec = sync_manifest.recover_incomplete_sync_rollbacks
    real_plan = sync_manifest.compute_sync_plan

    planned_downloads: list[int] = []

    def spy_rec(p):
        events.append("recover")
        return real_rec(p)

    def spy_plan(*a, **kw):
        events.append("plan")
        pl = real_plan(*a, **kw)
        planned_downloads.append(len(pl["to_download"]))
        return pl

    class FakeResp:
        status_code = 200
        def json(self):
            return target_m

    class FakeSess:
        def __enter__(self):
            return self
        def __exit__(self, *_a):
            return False
        def get(self, *_a, **_kw):
            return FakeResp()

    monkeypatch.setattr(cloud_sync, "recover_incomplete_sync_rollbacks", spy_rec)
    monkeypatch.setattr(cloud_sync, "compute_sync_plan", spy_plan)
    monkeypatch.setattr(cloud_sync, "_http_session", lambda: FakeSess())
    monkeypatch.setattr(cloud_sync, "staging_dir_for", lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("stop-after-plan")))

    with pytest.raises(RuntimeError, match="stop-after-plan"):
        cloud_sync.pull_server_from_cloud(cfg, manifest_sha256=target_sha)
    assert events[:2] == ["recover", "plan"], events
    assert planned_downloads == [1], planned_downloads
    assert not rb_dir.exists()
    assert (srv / "world" / "level.dat").read_bytes() == b"OLD_WORLD"


def test_upload_verifies_sha256_before_commit_for_s3_and_azure(tmp_path: Path, monkeypatch):
    """Same-size or resized mutations between manifest scan and upload abort BEFORE committing corrupt objects."""
    import hashlib
    from utils import cloud_sync, s3_client

    orig_bytes = b"A" * 32
    mutated_bytes = b"B" * 32
    wrong_sha = hashlib.sha256(orig_bytes).hexdigest()
    fp = tmp_path / "r.0.0.mca"
    fp.write_bytes(mutated_bytes)

    s3_cfg = {
        "cloud_s3_endpoint": "https://s3.invalid",
        "cloud_s3_bucket": "bkt",
        "cloud_s3_region": "auto",
        "cloud_s3_access_key": "ak",
        "cloud_s3_secret_key": "sk",
    }

    class FakeResp:
        def __init__(self, status=200, content=b"", headers=None, text=""):
            self.status_code = status
            self.content = content
            self.headers = headers or {}
            self.text = text

    class RecordingSess:
        def __init__(self):
            self.calls = []
        def post(self, url, data=None, headers=None, timeout=None, **kwargs):
            if "s3.invalid" in url:
                assert kwargs.get("allow_redirects") is False
            self.calls.append(("POST", url))
            if "uploads=" in url:
                return FakeResp(200, b"<InitiateMultipartUploadResult><UploadId>u1</UploadId></InitiateMultipartUploadResult>")
            return FakeResp(200, b"<CompleteMultipartUploadResult/>")
        def put(self, url, data=None, headers=None, timeout=None, **kwargs):
            if "s3.invalid" in url:
                assert kwargs.get("allow_redirects") is False
            self.calls.append(("PUT", url))
            return FakeResp(200, b"", headers={"ETag": '"etag-1"'})
        def delete(self, url, headers=None, timeout=None, **kwargs):
            if "s3.invalid" in url:
                assert kwargs.get("allow_redirects") is False
            self.calls.append(("DELETE", url))
            return FakeResp(204)

    # 1. S3 small file mutation -> refused with zero PUTs
    sess_s1 = RecordingSess()
    with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
        s3_client.upload_file(sess_s1, s3_cfg, f"objects/{wrong_sha}", fp, len(orig_bytes), expected_sha256=wrong_sha)
    assert sess_s1.calls == []

    # 2. S3 multipart mutation -> aborts uploadId and NEVER calls CompleteMultipartUpload
    monkeypatch.setattr(s3_client, "BLOCK_THRESHOLD_BYTES", 8)
    monkeypatch.setattr(s3_client, "BLOCK_CHUNK_BYTES", 16)
    sess_s2 = RecordingSess()
    with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
        s3_client.upload_file(sess_s2, s3_cfg, f"objects/{wrong_sha}", fp, len(orig_bytes), expected_sha256=wrong_sha)
    assert any(m == "DELETE" and "uploadId=u1" in u for m, u in sess_s2.calls), sess_s2.calls
    assert not any(m == "POST" and "uploadId=u1" in u for m, u in sess_s2.calls), sess_s2.calls

    # 3. Azure small file mutation -> refused with zero PUTs
    sess_az1 = RecordingSess()
    monkeypatch.setattr(cloud_sync, "_http_session", lambda: sess_az1)
    sas = "https://acct.blob.core.windows.net/cont?sv=2023&sig=fake"
    with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
        cloud_sync._upload_blob_file(sas, f"objects/{wrong_sha}", fp, len(orig_bytes), expected_sha256=wrong_sha)
    assert sess_az1.calls == []

    # 4. Azure chunked mutation -> NEVER calls Put Block List (comp=blocklist)
    monkeypatch.setattr(cloud_sync, "BLOCK_THRESHOLD_BYTES", 8)
    monkeypatch.setattr(cloud_sync, "BLOCK_CHUNK_BYTES", 16)
    sess_az2 = RecordingSess()
    monkeypatch.setattr(cloud_sync, "_http_session", lambda: sess_az2)
    with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
        cloud_sync._upload_blob_file(sas, f"objects/{wrong_sha}", fp, len(orig_bytes), expected_sha256=wrong_sha)
    assert not any("comp=blocklist" in u for _, u in sess_az2.calls), sess_az2.calls

    # 5. Matching SHA-256 commits cleanly on Azure chunked path
    good_sha = hashlib.sha256(mutated_bytes).hexdigest()
    sess_az3 = RecordingSess()
    monkeypatch.setattr(cloud_sync, "_http_session", lambda: sess_az3)
    cloud_sync._upload_blob_file(sas, f"objects/{good_sha}", fp, len(mutated_bytes), expected_sha256=good_sha)
    assert any("comp=blocklist" in u for m, u in sess_az3.calls if m == "PUT")


@pytest.mark.skipif(not _node_supports_sqlite(), reason="node:sqlite not supported in current Node.js runtime")
def test_worker_acquire_blocks_same_node_during_pushing_and_cleanup():
    """Worker acquire must reject same-node start while pushing or cloud_cleanup lease is active."""
    js = r"""
import { DatabaseSync } from "node:sqlite";
import fs from "node:fs";

let src = fs.readFileSync("cloudflare_worker/worker.js", "utf8");
src = src.replace('import { DurableObject } from "cloudflare:workers";', 'class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }');
const modUrl = "data:text/javascript;base64," + Buffer.from(src).toString("base64");
const { ClusterLockDO } = await import(modUrl);

const db = new DatabaseSync(":memory:");
const sql = {
  exec(q, ...args) {
    const stmt = db.prepare(q);
    if (/^\s*SELECT/i.test(q)) return { toArray: () => stmt.all(...args) };
    stmt.run(...args);
    return { toArray: () => [] };
  }
};
const d = new ClusterLockDO({ storage: { sql }, blockConcurrencyWhile: (fn) => fn() }, {});
async function post(action, body) {
  const r = await d.fetch(new Request(`https://do.internal/acqlock/${action}`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  }));
  return { status: r.status, data: await r.json() };
}

for (const phase of ["pushing", "cloud_cleanup"]) {
  if ((await post("reserve", { requester_id: "n1", phase, lease_id: `l-${phase}` })).status !== 200) throw new Error(`reserve ${phase} failed`);
  const rAcq = await post("acquire", { requester_id: "n1" });
  if (rAcq.status !== 409) throw new Error(`expected 409 same-node acquire during ${phase}, got ${rAcq.status}`);
  await post("release-reserve", { node_id: "n1", lease_id: `l-${phase}` });
}
// Same node transitioning from 'starting' reservation into acquire MUST still succeed (200)
if ((await post("reserve", { requester_id: "n1", phase: "starting", lease_id: "l-start" })).status !== 200) throw new Error("reserve starting failed");
if ((await post("acquire", { requester_id: "n1" })).status !== 200) throw new Error("same-node acquire from starting should succeed");
console.log("WORKER_SELF_LEASE_LOCK_OK");
"""
    res = subprocess.run(["node", "--input-type=module", "-e", js], cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"{res.stdout}\n{res.stderr}"
    assert "WORKER_SELF_LEASE_LOCK_OK" in res.stdout


@pytest.mark.skipif(not _node_supports_sqlite(), reason="node:sqlite not supported in current Node.js runtime")
def test_worker_unsynced_transfer_recover_remove_peer_and_azure_create_only():
    """Verify: unsynced commit-transfer requires signed grant, recover validates hex64 & Ed25519, remove-peer enforces Ed25519, Azure SAS uses sp=c."""
    js = r"""
import { DatabaseSync } from "node:sqlite";
import crypto from "node:crypto";
import fs from "node:fs";

let src = fs.readFileSync("cloudflare_worker/worker.js", "utf8");
src = src.replace('import { DurableObject } from "cloudflare:workers";', 'class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }');
const modUrl = "data:text/javascript;base64," + Buffer.from(src).toString("base64");
const { ClusterLockDO } = await import(modUrl);

const db = new DatabaseSync(":memory:");
const sql = {
  exec(q, ...args) {
    const stmt = db.prepare(q);
    if (/^\s*SELECT/i.test(q)) return { toArray: () => stmt.all(...args) };
    stmt.run(...args);
    return { toArray: () => [] };
  }
};
const azEnv = { AZURE_STORAGE_ACCOUNT: "acct", AZURE_STORAGE_CONTAINER: "cont", AZURE_STORAGE_KEY: Buffer.from("k".repeat(32)).toString("base64") };
const d = new ClusterLockDO({ storage: { sql }, blockConcurrencyWhile: (fn) => fn() }, azEnv);
function mkKey() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  return { sk: privateKey, pk: Buffer.from(publicKey.export({ type: "spki", format: "der" }).subarray(-32)).toString("base64url") };
}
function signReq(id, action, bodyStr, key) {
  const ts = String(Math.floor(Date.now() / 1000));
  const nonce = crypto.randomBytes(12).toString("hex");
  const bh = crypto.createHash("sha256").update(bodyStr).digest("hex");
  const sig = crypto.sign(null, Buffer.from(`${ts}\n${nonce}\n${id}\nPOST\n${action}\n${bh}`), key.sk);
  return { "X-MC-Node-Id": id, "X-MC-Node-Ts": ts, "X-MC-Node-Nonce": nonce, "X-MC-Node-PubKey": key.pk, "X-MC-Node-Sig": Buffer.from(sig).toString("base64url") };
}
function mkInvite(issuerId, issuerKey, targetId) {
  const gid = crypto.randomBytes(12).toString("hex");
  const exp = Math.floor(Date.now() / 1000) + 3600;
  const sig = crypto.sign(null, Buffer.from(`INVITE\nc1\n${issuerId}\n${targetId}\n${gid}\n${exp}`), issuerKey.sk);
  return { grant_id: gid, cluster_id: "c1", issuer_id: issuerId, target_node_id: targetId, exp, sig: Buffer.from(sig).toString("base64url") };
}
function mkTransfer(fromId, fromKey, toId, manSha, tid, expOffset = 600) {
  const exp = Math.floor(Date.now() / 1000) + expOffset;
  const sig = crypto.sign(null, Buffer.from(`TRANSFER\nc1\n${fromId}\n${toId}\n${manSha}\n${tid}\n${exp}`), fromKey.sk);
  return { cluster_id: "c1", from_owner_id: fromId, to_owner_id: toId, manifest_sha256: manSha, transfer_id: tid, exp, sig: Buffer.from(sig).toString("base64url") };
}
async function post(action, body, hdrs = {}) {
  const r = await d.fetch(new Request(`https://do.internal/c1/${action}`, {
    method: "POST", headers: { "Content-Type": "application/json", ...hdrs }, body: JSON.stringify(body),
  }));
  return { status: r.status, data: await r.json() };
}

const kAlice = mkKey();
const kBob = mkKey();
let b = { node_id: "alice", admins: ["alice"], cluster_owner: "alice", public_key: kAlice.pk };
await post("register-peer", b, signReq("alice", "register-peer", JSON.stringify(b), kAlice));
b = { node_id: "bob", public_key: kBob.pk, invite_grant: mkInvite("alice", kAlice, "bob") };
if ((await post("register-peer", b, signReq("bob", "register-peer", JSON.stringify(b), kBob))).status !== 200) throw new Error("bob reg failed");

// 1. Alice starts & marks stopped -> sync_state is 'dirty'
b = { requester_id: "alice" };
await post("acquire", b, signReq("alice", "acquire", JSON.stringify(b), kAlice));
b = { node_id: "alice" };
await post("mark-stopped", b, signReq("alice", "mark-stopped", JSON.stringify(b), kAlice));

// Bob cannot steal unsynced world without transfer_grant (409)
b = { new_owner_id: "bob" };
if ((await post("commit-transfer", b, signReq("bob", "commit-transfer", JSON.stringify(b), kBob))).status !== 409) throw new Error("unsynced commit-transfer allowed without grant");

// Forged transfer_grant signed by Bob -> 403
const manSha = "a".repeat(64);
b = { new_owner_id: "bob", manifest_sha256: manSha, transfer_grant: mkTransfer("alice", kBob, "bob", manSha, "tid-1") };
if ((await post("commit-transfer", b, signReq("bob", "commit-transfer", JSON.stringify(b), kBob))).status !== 403) throw new Error("forged transfer_grant allowed");

// Expired transfer_grant -> 403
b = { new_owner_id: "bob", manifest_sha256: manSha, transfer_grant: mkTransfer("alice", kAlice, "bob", manSha, "tid-exp", -10) };
if ((await post("commit-transfer", b, signReq("bob", "commit-transfer", JSON.stringify(b), kBob))).status !== 403) throw new Error("expired transfer_grant allowed");

// Valid transfer_grant from Alice -> 200, replay -> 403 (or 409 now that synced)
const goodGrant = mkTransfer("alice", kAlice, "bob", manSha, "tid-ok");
b = { new_owner_id: "bob", manifest_sha256: manSha, transfer_grant: goodGrant };
if ((await post("commit-transfer", b, signReq("bob", "commit-transfer", JSON.stringify(b), kBob))).status !== 200) throw new Error("valid transfer_grant rejected");

// 2. recover rejects junk manifest_sha256 (400)
b = { requester_id: "alice", confirm_peer_offline: true, manifest_sha256: "junk" };
if ((await post("recover", b, signReq("alice", "recover", JSON.stringify(b), kAlice))).status !== 400) throw new Error("recover accepted junk manifest_sha256");

// 3. Legacy unpinned owner/admin cannot call recover or remove-peer unsigned (403)
const dbL = new DatabaseSync(":memory:");
const sqlL = { exec(q, ...args) { const s = dbL.prepare(q); return /^\s*SELECT/i.test(q) ? { toArray: () => s.all(...args) } : (s.run(...args), { toArray: () => [] }); } };
const dL = new ClusterLockDO({ storage: { sql: sqlL }, blockConcurrencyWhile: (fn) => fn() }, {});
async function postL(action, body, hdrs = {}) {
  const r = await dL.fetch(new Request(`https://do.internal/leg2/${action}`, { method: "POST", headers: { "Content-Type": "application/json", ...hdrs }, body: JSON.stringify(body) }));
  return { status: r.status, data: await r.json() };
}
await postL("register-peer", { node_id: "o1" });
await postL("register-peer", { node_id: "m1" });
await postL("set-admins", { requester_id: "o1", admins: ["o1"] });
if ((await postL("recover", { requester_id: "o1", confirm_peer_offline: true })).status !== 403) throw new Error("unsigned recover allowed for unpinned owner");
if ((await postL("remove-peer", { requester_id: "o1", node_id: "m1" })).status !== 403) throw new Error("unsigned remove-peer allowed for unpinned owner");

// 4. Azure presigned PUT uses create-only sp=c (NOT cw)
const objKey = "objects/" + "f".repeat(64);
b = { requester_id: "bob", phase: "pushing", lease_id: "l-az" };
await post("reserve", b, signReq("bob", "reserve", JSON.stringify(b), kBob));
b = { requester_id: "bob", requests: [{ op: "put", key: objKey }] };
const rPre = await post("presign", b, signReq("bob", "presign", JSON.stringify(b), kBob));
if (rPre.status !== 200) throw new Error("azure presign put failed: " + JSON.stringify(rPre));
const sasUrl = new URL(rPre.data.urls[0].url);
if (sasUrl.searchParams.get("sp") !== "c") throw new Error(`expected sp=c, got sp=${sasUrl.searchParams.get("sp")}`);
if (sasUrl.searchParams.get("sv") !== "2026-04-06") throw new Error(`expected sv=2026-04-06, got sv=${sasUrl.searchParams.get("sv")}`);

console.log("WORKER_FOUR_FIXES_OK");
"""
    res = subprocess.run(["node", "--input-type=module", "-e", js], cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"{res.stdout}\n{res.stderr}"
    assert "WORKER_FOUR_FIXES_OK" in res.stdout


def test_handover_lost_reply_preserves_transfer_grant_and_refreshes_expired(tmp_path: Path, monkeypatch):
    """Lost commit reply carries last_transfer_grant; expired grant refreshes cleanly via previous owner."""
    from utils import cloud_sync, cluster_state, handover

    assert cloud_sync.AZURE_API_VERSION == "2026-04-06"

    alice_dir = tmp_path / "alice_st"
    bob_dir = tmp_path / "bob_st"
    alice_dir.mkdir()
    bob_dir.mkdir()
    monkeypatch.setenv("MC_BASE_STATE_DIR", str(tmp_path / "base"))

    sk_a, pk_a = ed25519.generate_keypair()
    man_sha = "c" * 64
    base_grant = ed25519.sign_transfer_grant(
        sk_a, cluster_id="c-tg", from_owner_id="alice", to_owner_id="bob",
        manifest_sha256=man_sha, transfer_id="tid-1", ttl_s=600,
    )

    # 1. _finalize_pending_handover_to_me_unlocked copies peer_own.last_transfer_grant to pending_cloud_commit
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(bob_dir))
    cfg_bob = {
        "enabled": True, "cluster_id": "c-tg", "cluster_secret": "s" * 48,
        "node_id": "bob", "node_name": "Bob", "server_dir": str(tmp_path / "srv_b"),
        "backups_dir": str(tmp_path / "bak_b"),
        "cloud_coordinator_url": "https://coord.test", "cloud_auth_mode": "presign", "cloud_storage_type": "presign",
        "peers": {"alice": {"name": "Alice", "endpoints": ["10.0.0.1:7842"], "public_key": ed25519.b64u_encode(pk_a)}},
    }
    cluster_state.save_cluster_config(cfg_bob)
    own_bob = {
        "cluster_id": "c-tg", "owner_id": "alice", "epoch": 1, "mc_state": "stopped",
        "pending_handover_commit": {"from_owner_id": "alice", "manifest_sha256": man_sha, "expected_cloud_epoch": 1},
    }
    peer_own_a = {
        "cluster_id": "c-tg", "owner_id": "bob", "owner_name": "Bob", "epoch": 2,
        "transfer_state": "idle", "transfer_id": "tid-1", "last_manifest_sha256": man_sha,
        "last_transfer_grant": base_grant,
    }
    seen_grants: list[dict | None] = []
    with mock.patch("utils.cloud_sync.fetch_cloud_state", return_value=(True, "ok", {"owner_id": "alice", "epoch": 1, "mc_state": "stopped", "sync_state": "dirty"})), \
         mock.patch("utils.cloud_sync.commit_cloud_p2p_transfer", side_effect=lambda _c, **kw: (seen_grants.append(kw.get("transfer_grant")) or (True, "ok", {"owner_id": "bob", "epoch": 2}))):
        ok_f, msg_f, _ = handover._finalize_pending_handover_to_me_unlocked(cfg_bob, own_bob, "alice", peer_own_a, cloud_epoch_at_start=1)
    assert ok_f, msg_f
    assert seen_grants == [base_grant]

    # 2. handle_handover_transfer_grant rejects wrong caller/manifest and re-signs fresh grant for committed owner
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(alice_dir))
    (alice_dir / "node_ed25519.json").write_text(json.dumps({"seed": ed25519.b64u_encode(sk_a), "public_key": ed25519.b64u_encode(pk_a)}))
    cfg_alice = dict(cfg_bob, node_id="alice", node_name="Alice")
    cluster_state.save_cluster_config(cfg_alice)
    cluster_state.save_ownership(peer_own_a)
    assert handover.handle_handover_transfer_grant(cfg_alice, {"requester_id": "eve"})[0] == 409
    assert handover.handle_handover_transfer_grant(cfg_alice, {"requester_id": "bob", "manifest_sha256": "d" * 64})[0] == 409
    code_g, resp_g = handover.handle_handover_transfer_grant(cfg_alice, {"requester_id": "bob", "manifest_sha256": man_sha})
    assert code_g == 200
    fresh_g = resp_g["transfer_grant"]
    assert fresh_g["transfer_id"].startswith("tid-1-r")
    assert fresh_g["exp"] >= int(time.time()) + 500

    # 3. _finalize_pending_cloud_commit_unlocked refreshes expired stored grant automatically before committing
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(bob_dir))
    expired_g = dict(base_grant, exp=int(time.time()) - 60)
    cluster_state.save_ownership({
        "cluster_id": "c-tg", "owner_id": "bob", "epoch": 2, "mc_state": "stopped",
        "pending_cloud_commit": {"from_owner_id": "alice", "manifest_sha256": man_sha, "expected_cloud_epoch": 1, "transfer_grant": expired_g},
    })
    seen_grants.clear()
    with mock.patch("utils.cloud_sync.fetch_cloud_state", return_value=(True, "ok", {"owner_id": "alice", "epoch": 1, "mc_state": "stopped", "sync_state": "dirty"})), \
         mock.patch("utils.handover._refresh_transfer_grant_from_peer", return_value=fresh_g) as m_ref, \
         mock.patch("utils.cloud_sync.commit_cloud_p2p_transfer", side_effect=lambda _c, **kw: (seen_grants.append(kw.get("transfer_grant")) or (True, "ok", {"owner_id": "bob", "epoch": 2}))):
        ok_r, msg_r, _ = handover._finalize_pending_cloud_commit_unlocked(cfg_bob)
    assert ok_r, msg_r
    m_ref.assert_called_once()
    assert seen_grants == [fresh_g]


def test_update_sh_preserves_git_repo_and_sync_backup_and_transfer_guards(tmp_path: Path):
    """Verify: update.sh refuses archive overwrite on failed pull, _scan fails closed, restore preserves prefixes, pre-sync backs up overwrites, transfer-owner requires pinned key."""
    from utils import backup_manager, sync_manifest

    # 1. update.sh must refuse overwriting a .git repo when git pull --ff-only fails
    u_txt = (REPO_ROOT / "update.sh").read_text(encoding="utf-8")
    assert "Refusing to overwrite your .git history" in u_txt
    pull_block = u_txt.split("git -C \"$REPO_INSTALL\" pull --ff-only", 1)[1].split("\n    else", 1)[0]
    assert "fetch_github_archive" not in pull_block
    assert "atomic_swap_repo" not in pull_block

    # 2. _scan_persistent_stats raises on unreadable synced file instead of silently omitting (which causes remote deletion)
    srv_s = tmp_path / "srv_scan"
    srv_s.mkdir()
    secret_f = srv_s / "mods.dat"
    secret_f.write_bytes(b"KEEP_ME")
    real_stat = os.DirEntry.stat if hasattr(os, "DirEntry") else None
    orig_scandir = os.scandir

    class UnreadableEntry:
        def __init__(self, real):
            self._r = real
            self.name = real.name
            self.path = real.path
        def is_symlink(self):
            return False
        def is_dir(self, follow_symlinks=False):
            return False
        def is_file(self, follow_symlinks=False):
            return True
        def stat(self, follow_symlinks=False):
            raise PermissionError("EACCES simulated")

    class FakeScan:
        def __init__(self, p):
            self._ctx = orig_scandir(p)
        def __enter__(self):
            return [UnreadableEntry(e) for e in self._ctx.__enter__()]
        def __exit__(self, *a):
            return self._ctx.__exit__(*a)

    with mock.patch("utils.sync_manifest.os.scandir", side_effect=FakeScan):
        with pytest.raises(RuntimeError, match="Unreadable synced entry"):
            sync_manifest._scan_persistent_stats(srv_s)
    assert real_stat is not None

    # 3. _swap_staged_server_dir preserves TAR_EXCLUDE_PREFIXES items (.mc-host-shared, .mc-backup-old)
    srv_r = tmp_path / "srv_restore"
    stage_r = tmp_path / "stage_restore"
    rb_r = tmp_path / "rb_restore"
    srv_r.mkdir()
    stage_r.mkdir()
    (srv_r / ".mc-host-shared").mkdir()
    (srv_r / ".mc-host-shared" / "keep.txt").write_bytes(b"SHARED")
    (srv_r / ".mc-backup-old").mkdir()
    (srv_r / ".mc-backup-old" / "old.txt").write_bytes(b"OLD_BKP")
    (stage_r / "server.jar").write_bytes(b"NEW_JAR")
    backup_manager._swap_staged_server_dir(stage_r, srv_r, rb_r)
    assert (srv_r / ".mc-host-shared" / "keep.txt").read_bytes() == b"SHARED"
    assert (srv_r / ".mc-backup-old" / "old.txt").read_bytes() == b"OLD_BKP"

    # 4. run_pre_sync_backup backs up overwritten files even when world/ directory does not exist yet
    srv_ow = tmp_path / "srv_ow"
    bkp_ow = tmp_path / "bkp_ow"
    srv_ow.mkdir()
    bkp_ow.mkdir()
    (srv_ow / "server.properties").write_bytes(b"motd=original\n")
    cfg_ow = {"backups_dir": str(bkp_ow), "pre_sync_backup": "delta", "backup_retention": 5}
    plan_ow = {"to_download": [{"path": "server.properties", "size": 10, "sha256": "0" * 64}], "to_delete": []}
    out_arc = backup_manager.run_pre_sync_backup(cfg_ow, srv_ow, plan_ow, transfer_id="tid-ow")
    assert out_arc is not None and out_arc.is_file()

    # 5. Worker transfer-owner rejects transferring ownership to a member with no pinned Ed25519 key (400)
    if _node_supports_sqlite():
        js = r"""
import { DatabaseSync } from "node:sqlite";
import crypto from "node:crypto";
import fs from "node:fs";
let src = fs.readFileSync("cloudflare_worker/worker.js", "utf8");
src = src.replace('import { DurableObject } from "cloudflare:workers";', 'class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }');
const modUrl = "data:text/javascript;base64," + Buffer.from(src).toString("base64");
const { ClusterLockDO } = await import(modUrl);
const db = new DatabaseSync(":memory:");
const sql = { exec(q, ...a) { const s = db.prepare(q); return /^\s*SELECT/i.test(q) ? { toArray: () => s.all(...a) } : (s.run(...a), { toArray: () => [] }); } };
const d = new ClusterLockDO({ storage: { sql }, blockConcurrencyWhile: (fn) => fn() }, {});
const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
const pk = Buffer.from(publicKey.export({ type: "spki", format: "der" }).subarray(-32)).toString("base64url");
function sign(id, act, bs) {
  const ts = String(Math.floor(Date.now() / 1000));
  const nonce = crypto.randomBytes(12).toString("hex");
  const bh = crypto.createHash("sha256").update(bs).digest("hex");
  const sig = crypto.sign(null, Buffer.from(`${ts}\n${nonce}\n${id}\nPOST\n${act}\n${bh}`), privateKey);
  return { "X-MC-Node-Id": id, "X-MC-Node-Ts": ts, "X-MC-Node-Nonce": nonce, "X-MC-Node-PubKey": pk, "X-MC-Node-Sig": Buffer.from(sig).toString("base64url") };
}
async function post(act, body, signer = "") {
  const bs = JSON.stringify(body);
  const h = { "Content-Type": "application/json", ...(signer ? sign(signer, act, bs) : {}) };
  const r = await d.fetch(new Request(`https://do.internal/tx/${act}`, { method: "POST", headers: h, body: bs }));
  return { status: r.status, data: await r.json() };
}
await post("register-peer", { node_id: "o1", admins: ["o1"], cluster_owner: "o1", public_key: pk }, "o1");
await post("register-peer", { node_id: "nokey", endpoints: ["10.0.0.2:7842"] }, "o1");
const rTx = await post("transfer-owner", { requester_id: "o1", new_owner: "nokey" }, "o1");
if (rTx.status !== 400) throw new Error(`expected 400 transfer-owner to keyless member, got ${rTx.status}: ${JSON.stringify(rTx)}`);
console.log("TRANSFER_OWNER_KEY_GUARD_OK");
"""
        res = subprocess.run(["node", "--input-type=module", "-e", js], cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
        assert res.returncode == 0, f"{res.stdout}\n{res.stderr}"
        assert "TRANSFER_OWNER_KEY_GUARD_OK" in res.stdout


def test_python_and_windows_deep_audit_fixes(tmp_path: Path, monkeypatch):
    """Verify Batch 1 (setup_wizard, cluster_state, tui, providers_win) and Batch 2 (Windows scripts) audit fixes."""
    import setup_wizard
    from utils import cluster_state, providers_win, tui

    # 1. cluster_state preserves invite_allow_console across reload
    st_dir = tmp_path / "st_cfg"
    st_dir.mkdir()
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(st_dir))
    monkeypatch.setenv("MC_BASE_STATE_DIR", str(tmp_path / "base_cfg"))
    cfg = cluster_state.load_cluster_config()
    cfg["invite_allow_console"] = True
    cluster_state.save_cluster_config(cfg)
    assert cluster_state.load_cluster_config()["invite_allow_console"] is True

    # 2. setup_wizard rejects unsafe server_jar traversal and out-of-range mc_port from invite token
    import base64
    for bad_fields in (
        {"server_jar": "../../evil.jar"},
        {"mc_port": 99999},
        {"mc_port": "abc"},
        {"voicechat_port": -1},
    ):
        tok_p = {
            "cluster_id": "bad-tok", "cluster_secret": "s" * 48,
            "initial_owner_id": "o1", "peer": {"node_id": "o1", "endpoints": ["10.0.0.1:7842"]},
            **bad_fields,
        }
        tok = "MCHOST-PAIR-v1:" + base64.urlsafe_b64encode(json.dumps(tok_p).encode()).decode()
        rc = setup_wizard.run_setup_wizard(
            role="join", invite_token=tok, non_interactive=True,
            server_path=str(tmp_path / "smp_bad"), profile="bad-p",
        )
        assert rc == 1, f"expected rc=1 for {bad_fields}, got {rc}"

    # 3. tui preserves voicechat_port=0, rejects non-100.* LAN IP as Tailscale, handles non-numeric elapsed_s
    cfg_t = {
        "node_id": "me", "node_name": "Me", "os": "linux", "server_dir": str(tmp_path / "srv_t"),
        "mc_port": 25565, "voicechat_port": 0,
        "providers": {"playit_address": "abc.playit.gg"},
    }
    res_lan = tui.resolve_active_host_info(
        cfg_t, {}, {"running": False}, None, None,
        [("p1", True, "ok", {"runtime": {"running": True, "udp_voicechat_open": True}, "ownership": {}, "_endpoint": "192.168.1.9:7842"})],
    )
    assert res_lan is not None
    assert "tailscale" not in res_lan["addresses"]

    # Non-numeric elapsed_s & ts=None with Playit should not crash and should render Playit
    tui.print_status_box(
        cfg_t,
        {"owner_id": "me", "owner_name": "Me", "epoch": 1, "mc_state": "stopped"},
        {"running": False, "tcp_open": False, "udp_voicechat_open": False},
        ts=None,
        cstate=None,
        peer_rows=[("p1", True, "ok", {"runtime": {"running": False}, "ownership": {"owner_id": "me", "epoch": 1}, "active_operation": {"state": "syncing", "elapsed_s": "abc"}, "_endpoint": "10.0.0.2:7842"})],
        playit_running=True,
        playit_address="abc.playit.gg",
    )

    # 4. providers_win.find_playit_exe ignores empty LOCALAPPDATA (no CWD relative path)
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    monkeypatch.setattr(providers_win.shutil, "which", lambda _n: None)
    monkeypatch.setattr(providers_win.Path, "is_file", lambda self: str(self).startswith("mc-host-manager"))
    assert providers_win.find_playit_exe({}) is None

    # 5. Windows scripts invariants + CRLF + BOM verification
    for rel, need_bom in (
        ("update.bat", False),
        ("windows/install-windows.ps1", True),
        ("windows/uninstall-mch-manager.bat", False),
        ("windows/passmyworld-launch.cmd", False),
        ("windows/setup.bat", False),
    ):
        raw = (REPO_ROOT / rel).read_bytes()
        assert b"\r\n" in raw and b"\n" not in raw.replace(b"\r\n", b""), f"CRLF violation in {rel}"
        if need_bom:
            assert raw.startswith(b"\xef\xbb\xbf"), f"Missing UTF-8 BOM in {rel}"
    upd_txt = (REPO_ROOT / "update.bat").read_text(encoding="utf-8")
    assert "Refusing to overwrite your .git history" in upd_txt
    assert "-SkipWizard" in upd_txt and "-NonInteractive" in upd_txt
    assert ".pmw_commit" in upd_txt
    assert "-EncodedCommand" in upd_txt
    uni_txt = (REPO_ROOT / "windows/uninstall-mch-manager.bat").read_text(encoding="utf-8")
    assert "ReparsePoint" in uni_txt
    assert "OneDrive" in uni_txt
    assert "mc_agent.py" in uni_txt
    inst_txt = (REPO_ROOT / "windows/install-windows.ps1").read_text(encoding="utf-8-sig")
    assert "-PassThru" in inst_txt and "$elevProc.ExitCode" in inst_txt
    assert "$repoNew = \"$repoLink.new\"" in inst_txt
    lch_txt = (REPO_ROOT / "windows/passmyworld-launch.cmd").read_text(encoding="utf-8")
    assert "if errorlevel 20" not in lch_txt
    assert "--record-current" in lch_txt
    set_txt = (REPO_ROOT / "windows/setup.bat").read_text(encoding="utf-8")
    assert "PMW_SETUP_RC" in set_txt
    # Also verify failed wizard validation leaves MC_SERVER_PROFILE untouched
    assert "MC_SERVER_PROFILE" not in os.environ
