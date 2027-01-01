"""Regression tests for Rounds 1-6 recursive adversarial audit findings."""
from __future__ import annotations

import io
import json
import shutil
import subprocess
import tarfile
from pathlib import Path
from unittest import mock

import pytest

from utils import backup_manager, cli_lifecycle, cloud_sync, cluster_api, cluster_state


REPO_ROOT = Path(__file__).resolve().parent.parent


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


@pytest.mark.skipif(not _node_supports_sqlite(), reason="node:sqlite not supported in current Node.js runtime")
def test_worker_security_invariants_round6():
    """Verify BUG-003, BUG-004, BUG-005, BUG-006, and BUG-007 on real ClusterLockDO."""
    js = r"""
import { DatabaseSync } from "node:sqlite";
import crypto from "node:crypto";
import fs from "node:fs";

let src = fs.readFileSync("cloudflare_worker/worker.js", "utf8");
src = src.replace('import { DurableObject } from "cloudflare:workers";', 'class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }');
const modUrl = "data:text/javascript;base64," + Buffer.from(src).toString("base64");
const { ClusterLockDO } = await import(modUrl);

function makeDO(env = {}) {
  const db = new DatabaseSync(":memory:");
  const sql = {
    exec(q, ...args) {
      const stmt = db.prepare(q);
      if (/^\s*SELECT/i.test(q)) return { toArray: () => stmt.all(...args) };
      stmt.run(...args);
      return { toArray: () => [] };
    }
  };
  return new ClusterLockDO({ storage: { sql }, blockConcurrencyWhile: (fn) => fn() }, env);
}
async function post(d, action, body, headers = {}) {
  const r = await d.fetch(new Request(`https://do.internal/c1/${action}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(body),
  }));
  return { status: r.status, data: await r.json() };
}
function mkKey() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const raw = publicKey.export({ type: "spki", format: "der" }).subarray(-32);
  return { raw, b64u: Buffer.from(raw).toString("base64url"), sk: privateKey };
}
function signEd(nodeId, action, bodyStr, key) {
  const ts = String(Math.floor(Date.now() / 1000));
  const nonce = crypto.randomBytes(12).toString("hex");
  const bh = crypto.createHash("sha256").update(bodyStr).digest("hex");
  const sig = crypto.sign(null, Buffer.from(`${ts}\n${nonce}\n${nodeId}\nPOST\n${action}\n${bh}`), key.sk);
  return { "X-MC-Node-Id": nodeId, "X-MC-Node-Ts": ts, "X-MC-Node-Nonce": nonce, "X-MC-Node-PubKey": key.b64u, "X-MC-Node-Sig": Buffer.from(sig).toString("base64url") };
}

const d = makeDO();
const kOwner = mkKey();
const kBob = mkKey();
const kEvil = mkKey();

// Register owner-a & bob with Ed25519 keys, set owner-a as Cluster Owner + unpinned legacy admin-u
let b = { node_id: "owner-a", endpoints: ["10.0.0.1:7842"], public_key: kOwner.b64u };
let r = await post(d, "register-peer", b, signEd("owner-a", "register-peer", JSON.stringify(b), kOwner));
if (r.status !== 200) throw new Error("owner reg failed");
b = { node_id: "bob", endpoints: ["10.0.0.2:7842"], public_key: kBob.b64u };
r = await post(d, "register-peer", b, signEd("bob", "register-peer", JSON.stringify(b), kBob));
if (r.status !== 200) throw new Error("bob reg failed");
b = { requester_id: "owner-a", admins: ["owner-a", "admin-u"] };
r = await post(d, "set-admins", b, signEd("owner-a", "set-admins", JSON.stringify(b), kOwner));
if (r.status !== 200) throw new Error("set-admins failed");

// BUG-005: Owner self-leave must be rejected (403) so owner pubkey cannot be wiped and hijacked
b = { node_id: "owner-a", requester_id: "owner-a" };
r = await post(d, "remove-peer", b, signEd("owner-a", "remove-peer", JSON.stringify(b), kOwner));
if (r.status !== 403) throw new Error("expected 403 on owner self-leave, got " + r.status);

// BUG-007: Revoke bob, then spoof unpinned admin-u header -> MUST NOT un-revoke bob (403)
b = { requester_id: "owner-a", node_id: "bob" };
r = await post(d, "remove-peer", b, signEd("owner-a", "remove-peer", JSON.stringify(b), kOwner));
if (r.status !== 200) throw new Error("revoke bob failed");
b = { node_id: "bob", endpoints: ["10.0.0.9:7842"], public_key: kEvil.b64u };
r = await post(d, "register-peer", b, { "X-MC-Node-Id": "admin-u" });
if (r.status !== 403) throw new Error("expected 403 unpinned admin un-revoke, got " + r.status);

// Verified owner-a re-adding bob succeeds (200)
b = { node_id: "bob", endpoints: ["10.0.0.2:7842"], public_key: kBob.b64u };
r = await post(d, "register-peer", b, signEd("owner-a", "register-peer", JSON.stringify(b), kOwner));
if (r.status !== 200) throw new Error("expected 200 verified owner re-add bob, got " + r.status);

// BUG-006: mark-synced blocks malformed manifest_sha256 (400) and can_host=false non-owner (403)
b = { requester_id: "owner-a", target_id: "bob", permissions: { can_host: false } };
r = await post(d, "set-permissions", b, signEd("owner-a", "set-permissions", JSON.stringify(b), kOwner));
if (r.status !== 200) throw new Error("set perms failed");
b = { node_id: "bob", manifest_sha256: "../../evil-not-sha" };
r = await post(d, "mark-synced", b, signEd("bob", "mark-synced", JSON.stringify(b), kBob));
if (r.status !== 400) throw new Error("expected 400 bad manifest_sha256, got " + r.status);
b = { node_id: "bob", manifest_sha256: "a".repeat(64) };
r = await post(d, "mark-synced", b, signEd("bob", "mark-synced", JSON.stringify(b), kBob));
if (r.status !== 403) throw new Error("expected 403 can_host=false mark-synced, got " + r.status);

// BUG-006 exception: running owner CAN still flush final save even if restricted
b = { requester_id: "owner-a" };
r = await post(d, "acquire", b, signEd("owner-a", "acquire", JSON.stringify(b), kOwner));
if (r.status !== 200) throw new Error("acquire failed");
b = { node_id: "owner-a", manifest_sha256: "b".repeat(64) };
r = await post(d, "mark-synced", b, signEd("owner-a", "mark-synced", JSON.stringify(b), kOwner));
if (r.status !== 200) throw new Error("expected 200 owner mark-synced, got " + r.status);

// BUG-003: Reserved JS prototype keys rejected (400)
for (const badId of ["__proto__", "constructor", "prototype"]) {
  b = { requester_id: "owner-a", target_id: badId, permissions: { can_host: false } };
  r = await post(d, "set-permissions", b, signEd("owner-a", "set-permissions", JSON.stringify(b), kOwner));
  if (r.status !== 400) throw new Error(`expected 400 for reserved target ${badId}, got ${r.status}`);
  b = { requester_id: "owner-a", admins: ["owner-a", badId] };
  r = await post(d, "set-admins", b, signEd("owner-a", "set-admins", JSON.stringify(b), kOwner));
  if (r.status !== 400) throw new Error(`expected 400 for reserved admin ${badId}, got ${r.status}`);
}

// BUG-004: transfer-owner rejects unknown ghost member (400)
b = { requester_id: "owner-a", new_owner: "typo-ghost-999" };
r = await post(d, "transfer-owner", b, signEd("owner-a", "transfer-owner", JSON.stringify(b), kOwner));
if (r.status !== 400) throw new Error("expected 400 for ghost transfer-owner, got " + r.status);

// BUG-005 extra: unpinned owner key self-registration rejected once cluster roles exist
const d2 = makeDO();
b = { requester_id: "owner-x", admins: ["owner-x"] };
await post(d2, "set-admins", b);
b = { node_id: "owner-x", endpoints: ["10.0.0.9:7842"], public_key: kEvil.b64u };
r = await post(d2, "register-peer", b, signEd("owner-x", "register-peer", JSON.stringify(b), kEvil));
if (r.status !== 403) throw new Error("expected 403 unpinned owner key takeover, got " + r.status);

console.log("WORKER_ROUND6_OK");
"""
    res = subprocess.run(["node", "--input-type=module", "-e", js], cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"{res.stdout}\n{res.stderr}"
    assert "WORKER_ROUND6_OK" in res.stdout


def test_console_cli_restricted_disabled_and_send_error_feedback(monkeypatch, capsys):
    """Verify BUG-001: restricted opens with allow_console=False, disabled returns clear 403, send errors print."""
    import mc_cli

    # 1. console_mode="disabled" with allow_console=True must fail clearly (not "not running")
    cfg_dis = {"allow_console": True, "console_mode": "disabled"}
    assert cli_lifecycle.cmd_win_console(cfg_dis, inline=True) == 1
    assert "disabled" in capsys.readouterr().err.lower()

    # 2. Backend 403 on logs endpoint must print policy denial, not "not running"
    cfg_ok = {"allow_console": False, "console_mode": "restricted"}
    monkeypatch.setattr(mc_cli, "_agent_alive", lambda _c: True)
    monkeypatch.setattr(mc_cli, "_local_get", lambda _c, path, timeout=2.5: (403, {"ok": False, "msg": "Policy blocked"}))
    assert cli_lifecycle.cmd_win_console(cfg_ok, inline=True) == 1
    err = capsys.readouterr().err
    assert "Policy blocked" in err and "not running" not in err.lower()

    # 3. Restricted mode with allow_console=False CAN open and surfaces [DENIED] on blocked send
    inputs = iter(["op attacker", ".detach"])
    out_buf = io.StringIO()
    out_buf.isatty = lambda: False  # type: ignore[attr-defined]
    monkeypatch.setattr(mc_cli, "_local_get", lambda _c, path, timeout=2.5: (200, {"running": True, "logs": ["ready"]}))
    monkeypatch.setattr(mc_cli, "_local_post", lambda _c, path, body, timeout=5.0: (403, {"ok": False, "msg": "Command 'op' denied"}))
    monkeypatch.setattr(mc_cli.sys, "stdin", mock.Mock(isatty=lambda: False, readline=lambda: next(inputs, "") + "\n"))
    monkeypatch.setattr(mc_cli.sys, "stdout", out_buf)
    assert cli_lifecycle.cmd_win_console(cfg_ok, inline=True) == 0
    out = out_buf.getvalue()
    assert "[DENIED]" in out and "Command 'op' denied" in out


def test_pin_cloud_manifest_warns_when_object_list_fetch_fails(monkeypatch, capsys):
    """Verify BUG-002: pin_cloud_manifest emits warning when object_shas could not be fetched."""
    cfg = {
        "enabled": True,
        "cluster_id": "c1",
        "cluster_secret": "s" * 32,
        "node_id": "owner-a",
        "cloud_coordinator_url": "https://coord.invalid",
        "cloud_s3_endpoint": "https://s3.invalid",
        "cloud_s3_bucket": "bkt",
        "cloud_s3_access_key": "ak",
        "cloud_s3_secret_key": "sk",
    }
    sha = "a" * 64
    monkeypatch.setattr(cloud_sync, "_http_session", lambda: object())
    monkeypatch.setattr(
        cloud_sync.s3_client,
        "get_object_response",
        lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("network timeout")),
    )
    monkeypatch.setattr(cloud_sync, "_do_request", lambda *_a, **_kw: (True, 200, {"state": {"trusted_manifests": [sha]}}))
    ok, msg, _ = cloud_sync.pin_cloud_manifest(cfg, sha)
    assert ok is True
    assert "warning: object list not pinned" in msg.lower()
    assert "[WARN]" in capsys.readouterr().out


def test_mint_temp_delete_sas_passes_azure_key_via_env_not_argv(monkeypatch):
    """Verify BUG-008: master Azure storage key is never passed on command-line argv."""
    calls: list[tuple[list[str], dict | None]] = []

    def fake_run(cmd, env=None, **_kw):
        calls.append((list(cmd), env))
        if "keys" in cmd:
            return mock.Mock(returncode=0, stdout="SUPER_SECRET_AZ_KEY==\n")
        return mock.Mock(returncode=0, stdout="sv=2023-11-03&sp=dl&sig=abc\n")

    monkeypatch.setattr(cloud_sync.shutil, "which", lambda _name: "/usr/bin/az")
    monkeypatch.setattr(cloud_sync.subprocess, "run", fake_run)
    sas = cloud_sync._mint_temp_delete_sas("https://myacct.blob.core.windows.net/mycont?sv=2023&sig=old")
    assert "sv=2023-11-03" in sas
    assert len(calls) == 2
    sas_cmd, sas_env = calls[1]
    assert "--account-key" not in sas_cmd
    assert "SUPER_SECRET_AZ_KEY==" not in " ".join(sas_cmd)
    assert sas_env is not None and sas_env.get("AZURE_STORAGE_KEY") == "SUPER_SECRET_AZ_KEY=="


def test_extract_tar_to_stage_rejects_fifo_special_files(tmp_path: Path):
    """Verify BUG-009: special files (FIFO/device) are rejected explicitly before extraction."""
    arc = tmp_path / "evil.tar.gz"
    with tarfile.open(arc, "w:gz") as tf:
        ti = tarfile.TarInfo("world/badpipe")
        ti.type = tarfile.FIFOTYPE
        tf.addfile(ti, io.BytesIO(b""))
    with pytest.raises(ValueError, match="special file"):
        backup_manager._extract_tar_to_stage(arc, tmp_path / "stage")


def test_cluster_api_owner_transfer_rejects_reserved_and_unknown_members(tmp_path: Path, monkeypatch):
    """Verify BUG-003/BUG-004 on P2P /v1/cluster/owner-transfer."""
    prof_dir = tmp_path / "prof"
    prof_dir.mkdir()
    monkeypatch.setattr(cluster_state, "get_cluster_state_dir", lambda: prof_dir)
    monkeypatch.setattr(cluster_api, "get_cluster_state_dir", lambda: prof_dir)
    cfg = {
        "enabled": True,
        "cluster_id": "c1",
        "node_id": "owner-a",
        "cluster_owner": "owner-a",
        "cluster_secret": "s" * 32,
        "admins": ["owner-a"],
        "peers": {"peer-b": {"name": "Peer B"}},
    }
    cluster_state.save_cluster_config(cfg)

    class FakeHandler:
        def __init__(self, body_obj):
            self.headers = {"X-MC-Cluster-Sender": "owner-a"}
            self.raw_body = json.dumps(body_obj).encode()
            self.resp = None

    monkeypatch.setattr(cluster_api, "_send_json", lambda h, obj, code=200: setattr(h, "resp", (code, obj)))
    monkeypatch.setattr(cluster_api, "_read_raw_body", lambda h: h.raw_body)
    monkeypatch.setattr(cluster_api, "_verify_cluster_auth", lambda *_a, **_kw: (True, cfg))
    monkeypatch.setattr(cluster_api, "_verify_sender_identity_ed25519", lambda *_a, **_kw: (True, "OK"))

    for bad_owner in ("constructor", "__proto__", "ghost-typo"):
        h = FakeHandler({"new_owner": bad_owner})
        assert cluster_api.handle_cluster_post(h, "/v1/cluster/owner-transfer", None)
        assert h.resp[0] == 400, (bad_owner, h.resp)


def test_round11_extreme_edge_cases(tmp_path: Path):
    """Verify R11-001 through R11-006 Python edge-case fixes."""
    import zipfile
    from utils import ed25519, s3_client

    # R11-001: tar backslash / colon traversal rejected on Linux too (both _extract_tar_to_stage and restore_delta_backup)
    import hashlib
    for name in ("world\\..\\evil", "world/C:/evil"):
        arc = tmp_path / f"{abs(hash(name))}.tar.gz"
        with tarfile.open(arc, "w:gz") as tf:
            ti = tarfile.TarInfo(name)
            ti.size = 1
            tf.addfile(ti, io.BytesIO(b"x"))
        with pytest.raises(ValueError, match="Unsafe path"):
            backup_manager._extract_tar_to_stage(arc, tmp_path / f"s_{abs(hash(name))}")
        digest = hashlib.sha256(arc.read_bytes()).hexdigest()
        arc.with_name(arc.name + ".sha256").write_text(f"{digest}  {arc.name}\n", encoding="utf-8")
        ok_d, msg_d = backup_manager.restore_delta_backup(arc, tmp_path / f"d_{abs(hash(name))}")
        assert ok_d is False and "unsafe path" in msg_d.lower()

    # R11-003: ZIP colon/drive path rejected
    zp = tmp_path / "drive.zip"
    srv = tmp_path / "srv_zip"
    (srv / "world").mkdir(parents=True)
    (srv / "world" / "level.dat").write_bytes(b"SAFE")
    with zipfile.ZipFile(zp, "w") as zf:
        zf.writestr("world/C:/evil", b"EVIL")
    assert backup_manager.restore_backup(zp, srv) is False

    # R11-002: verify_permission_policy rejects float/str/bool revisions & timestamps
    sk, pk = ed25519.generate_keypair()
    pk_b64 = ed25519.b64u_encode(pk)
    cfg_own = {"cluster_id": "c1", "node_id": "o1", "cluster_owner": "o1", "public_key": pk_b64, "admins": ["o1"]}
    pol = cluster_state.sign_permission_policy(cfg_own, revision=5, ttl_seconds=600, ed25519_seed=sk)
    assert cluster_state.verify_permission_policy(pol, expected_cluster_id="c1", expected_owner_id="o1", expected_owner_pubkey=pk_b64, min_revision=1)[0]
    for bad_pol in (
        {**pol, "policy_revision": 5.9},
        {**pol, "policy_revision": "5"},
        {**pol, "policy_revision": True},
        {**pol, "expires_at": float(pol["expires_at"])},
    ):
        assert not cluster_state.verify_permission_policy(bad_pol, expected_cluster_id="c1", expected_owner_id="o1", expected_owner_pubkey=pk_b64, min_revision=1)[0]

    # R11-004: normalize_console_command rejects non-strings and Unicode bidi/zero-width chars
    for bad_cmd in (123, True, None, "say \u202e hi", "list\u200b;op"):
        assert cluster_state.normalize_console_command(bad_cmd)[0] is False  # type: ignore[arg-type]

    # R11-005: append_history tolerates corrupted history / epoch types
    bad_own = {"history": "corrupt", "epoch": "abc", "owner_id": "h1"}
    cluster_state.append_history(bad_own, "ev", "det")
    assert isinstance(bad_own["history"], list) and len(bad_own["history"]) == 1
    assert bad_own["history"][0]["epoch"] == 0

    # R11-006: redact_cloud_secrets redacts bare sig= and cluster signature headers
    assert "BARE_SIG_123" not in s3_client.redact_cloud_secrets("sig=BARE_SIG_123")
    assert "DEADBEEF" not in s3_client.redact_cloud_secrets("X-MC-Cluster-Sig: DEADBEEF")
    assert "FEEDFACE" not in s3_client.redact_cloud_secrets("X-MC-Node-Sig: FEEDFACE")


@pytest.mark.skipif(not _node_supports_sqlite(), reason="node:sqlite not supported in current Node.js runtime")
def test_round11_worker_edge_cases():
    """Verify R11-008 through R11-011 on real ClusterLockDO."""
    js = r"""
import { DatabaseSync } from "node:sqlite";
import fs from "node:fs";

let src = fs.readFileSync("cloudflare_worker/worker.js", "utf8");
src = src.replace('import { DurableObject } from "cloudflare:workers";', 'class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }');
const modUrl = "data:text/javascript;base64," + Buffer.from(src).toString("base64");
const { ClusterLockDO } = await import(modUrl);

function makeDO(env = {}) {
  const db = new DatabaseSync(":memory:");
  const sql = {
    exec(q, ...args) {
      const stmt = db.prepare(q);
      if (/^\s*SELECT/i.test(q)) return { toArray: () => stmt.all(...args) };
      stmt.run(...args);
      return { toArray: () => [] };
    }
  };
  return new ClusterLockDO({ storage: { sql }, blockConcurrencyWhile: (fn) => fn() }, env);
}
async function post(d, action, body) {
  const r = await d.fetch(new Request(`https://do.internal/r11/${action}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  }));
  return { status: r.status, data: await r.json() };
}

const crypto0 = await import("node:crypto");
const { publicKey: pkO1, privateKey: skO1 } = crypto0.generateKeyPairSync("ed25519");
const pkO1B64 = Buffer.from(pkO1.export({ type: "spki", format: "der" }).subarray(-32)).toString("base64url");
async function postSignedO1(dObj, action, body) {
  const bs = JSON.stringify(body);
  const ts = String(Math.floor(Date.now() / 1000));
  const nonce = crypto0.randomBytes(12).toString("hex");
  const bh = crypto0.createHash("sha256").update(bs).digest("hex");
  const sig = crypto0.sign(null, Buffer.from(`${ts}\n${nonce}\no1\nPOST\n${action}\n${bh}`), skO1);
  const r = await dObj.fetch(new Request(`https://do.internal/r11/${action}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-MC-Node-Id": "o1", "X-MC-Node-Ts": ts, "X-MC-Node-Nonce": nonce, "X-MC-Node-PubKey": pkO1B64, "X-MC-Node-Sig": Buffer.from(sig).toString("base64url") },
    body: bs,
  }));
  return { status: r.status, data: await r.json() };
}
const d = makeDO({ S3_ENDPOINT: "https://s3.invalid", S3_BUCKET: "b", S3_ACCESS_KEY: "ak", S3_SECRET_KEY: "sk" });
await postSignedO1(d, "register-peer", { node_id: "o1", endpoints: ["10.0.0.1:7842"], public_key: pkO1B64 });
await postSignedO1(d, "set-admins", { requester_id: "o1", admins: ["o1"] });

// R11-009: boolean/float/string expected_epoch rejected (400)
await postSignedO1(d, "acquire", { requester_id: "o1" });
for (const badEp of [true, false, "1", 1.5, -1, "abc"]) {
  const r = await postSignedO1(d, "mark-synced", { node_id: "o1", manifest_sha256: "a".repeat(64), expected_epoch: badEp });
  if (r.status !== 400) throw new Error(`expected 400 for expected_epoch=${JSON.stringify(badEp)}, got ${r.status}`);
}

// R11-011: reserved IDs rejected on acquire/reserve/recover/pin-manifest, non-string rejected in set-admins
for (const [act, body, signed] of [
  ["acquire", { requester_id: "constructor" }, false],
  ["reserve", { requester_id: "__proto__", phase: "starting" }, false],
  ["recover", { requester_id: "prototype", confirm_peer_offline: true }, false],
  ["pin-manifest", { requester_id: "constructor", manifest_sha256: "a".repeat(64) }, false],
  ["set-admins", { requester_id: "o1", admins: ["o1", 123] }, true],
  ["set-admins", { requester_id: "o1", admins: ["o1", null] }, true],
]) {
  const r = signed ? await postSignedO1(d, act, body) : await post(d, act, body);
  if (r.status !== 400) throw new Error(`expected 400 for ${act} ${JSON.stringify(body)}, got ${r.status}`);
}

// R11-008: empty lease_id cannot clear active lease
const dRel = makeDO();
await post(dRel, "reserve", { requester_id: "o1", phase: "pushing", lease_id: "lease-LIVE-1" });
await post(dRel, "release-reserve", { node_id: "o1", lease_id: "" });
const st1 = await (await dRel.fetch(new Request("https://do.internal/r11/state"))).json();
if (!st1.state.pending_start || st1.state.pending_start.lease_id !== "lease-LIVE-1") {
  throw new Error("empty lease_id cleared active lease-LIVE-1");
}
await post(dRel, "release-reserve", { node_id: "o1", lease_id: "lease-LIVE-1" });
const st2 = await (await dRel.fetch(new Request("https://do.internal/r11/state"))).json();
if (st2.state.pending_start) throw new Error("matching lease_id did not clear lease-LIVE-1");

// R11-010: presign rejects boolean/string expires_s strictly with 400 (with signed Ed25519 identity)
const crypto = await import("node:crypto");
const { publicKey: pkR11, privateKey: skR11 } = crypto.generateKeyPairSync("ed25519");
const pkR11Raw = pkR11.export({ type: "spki", format: "der" }).subarray(-32);
const pkR11B64 = Buffer.from(pkR11Raw).toString("base64url");
function signR11(nodeId, action, bodyObj) {
  const bs = JSON.stringify(bodyObj);
  const ts = String(Math.floor(Date.now() / 1000));
  const nonce = crypto.randomBytes(12).toString("hex");
  const bh = crypto.createHash("sha256").update(bs).digest("hex");
  const sig = crypto.sign(null, Buffer.from(`${ts}\n${nonce}\n${nodeId}\nPOST\n${action}\n${bh}`), skR11);
  return { bs, hdrs: { "Content-Type": "application/json", "X-MC-Node-Id": nodeId, "X-MC-Node-Ts": ts, "X-MC-Node-Nonce": nonce, "X-MC-Node-PubKey": pkR11B64, "X-MC-Node-Sig": Buffer.from(sig).toString("base64url") } };
}
const dPr = makeDO({ S3_ENDPOINT: "https://s3.invalid", S3_BUCKET: "b", S3_ACCESS_KEY: "ak", S3_SECRET_KEY: "sk" });
const sReg = signR11("o1", "register-peer", { node_id: "o1", endpoints: ["10.0.0.1:7842"], public_key: pkR11B64 });
await dPr.fetch(new Request("https://do.internal/r11/register-peer", { method: "POST", headers: sReg.hdrs, body: sReg.bs }));
for (const badExp of [true, false, "300", 1.5, 0, 301]) {
  const sPre = signR11("o1", "presign", { requester_id: "o1", expires_s: badExp, requests: [{ op: "get", key: "objects/" + "3".repeat(64) }] });
  const rExp = await dPr.fetch(new Request("https://do.internal/r11/presign", { method: "POST", headers: sPre.hdrs, body: sPre.bs }));
  if (rExp.status !== 400) throw new Error(`expected 400 for presign expires_s=${JSON.stringify(badExp)}, got ${rExp.status}`);
}

console.log("WORKER_R11_OK");
"""
    res = subprocess.run(["node", "--input-type=module", "-e", js], cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"{res.stdout}\n{res.stderr}"
    assert "WORKER_R11_OK" in res.stdout
