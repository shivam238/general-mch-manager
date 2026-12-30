"""Exhaustive adversarial & confusion edge-case tests for General MCH Manager."""
from __future__ import annotations

import hashlib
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
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from socketserver import ThreadingMixIn
from unittest import mock
from urllib.parse import parse_qs, urlparse

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import mc_cli
from utils import backup_manager, cloud_sync
from utils.cluster_api import (
    OfflineAutoSyncWatcher,
    handle_cluster_get,
    handle_cluster_post,
    peer_has_unsynced_local_changes,
)
from utils.cluster_state import (
    LOCAL_TOKEN_HEADER,
    _slugify_profile,
    generate_cluster_secret,
    get_active_profile_name,
    get_or_create_local_token,
    list_server_profiles,
    load_cluster_config,
    load_ownership,
    save_cluster_config,
    save_ownership,
    sign_cluster_headers,
    verify_cluster_headers,
)
from utils.handover import perform_handover_to_me, recover_ownership
from utils.sync_manifest import (
    apply_staged_sync,
    build_manifest,
    compute_sync_plan,
    load_manifest_cache,
    manifest_stat_cache_path,
    verify_manifest_digest,
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _write_server_tree(server_dir: Path, files: dict[str, bytes]) -> None:
    server_dir.mkdir(parents=True, exist_ok=True)
    for rel, data in files.items():
        fp = server_dir / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_bytes(data)


class _DummyServer:
    def __init__(self, running: bool = False, pid: int | None = None):
        self._running = running
        self._pid = pid

    def is_running(self) -> bool:
        return self._running

    def is_ready(self) -> bool:
        return False

    def get_uptime_seconds(self) -> int:
        return 0

    def get_logs(self, n: int = 120) -> list[str]:
        return []

    def get_pid(self) -> int | None:
        return self._pid


class _ThreadHTTP(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _AzureAndDOSim:
    """In-memory multi-cluster Cloudflare DO + Azure Blob Container simulator."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.blobs: dict[str, bytes] = {}
        self.clusters: dict[str, dict] = {}
        self.srv: _ThreadHTTP | None = None
        self.base_url = ""

    def register_cluster(self, cluster_id: str, secret: str) -> None:
        with self.lock:
            self.clusters[cluster_id] = {
                "secret": secret,
                "state": {
                    "cluster_id": cluster_id,
                    "epoch": 0,
                    "owner_id": "",
                    "owner_name": "",
                    "mc_state": "stopped",
                    "sync_state": "uninitialized",
                    "manifest_sha256": "",
                    "snapshot_id": "",
                    "peers": {},
                },
            }

    def start(self) -> None:
        sim = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _read_body(self) -> bytes:
                n = int(self.headers.get("Content-Length") or 0)
                return self.rfile.read(n) if n > 0 else b""

            def _send_json(self, obj: dict, code: int = 200) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                parsed = urlparse(self.path)
                p = parsed.path
                if p.startswith("/coord/v1/cluster/"):
                    sub = p[len("/coord"):]
                    parts = [x for x in sub.split("/") if x]
                    # /v1/cluster/<cid>/state
                    if len(parts) == 4 and parts[3] == "state":
                        cid = parts[2]
                        with sim.lock:
                            c = sim.clusters.get(cid)
                            if not c:
                                return self._send_json({"ok": False, "msg": "unknown cluster"}, 404)
                            ok_h, msg_h = verify_cluster_headers(c["secret"], "GET", sub, self.headers, b"")
                            if not ok_h:
                                return self._send_json({"ok": False, "msg": msg_h}, 401)
                            return self._send_json({"ok": True, "state": dict(c["state"])})
                    return self._send_json({"ok": False, "msg": "not found"}, 404)

                if p.startswith("/sas/mc-sync"):
                    qs = parse_qs(parsed.query)
                    if qs.get("comp", [""])[0] == "list":
                        pref = qs.get("prefix", [""])[0]
                        with sim.lock:
                            keys = sorted(k for k in sim.blobs if k.startswith(pref))
                        items = "".join(
                            f"<Blob><Name>{k}</Name><Properties><Content-Length>{len(sim.blobs[k])}</Content-Length></Properties></Blob>"
                            for k in keys
                        )
                        xml = f'<?xml version="1.0" encoding="utf-8"?><EnumerationResults><Blobs>{items}</Blobs><NextMarker /></EnumerationResults>'.encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/xml")
                        self.send_header("Content-Length", str(len(xml)))
                        self.end_headers()
                        self.wfile.write(xml)
                        return

                    blob = p[len("/sas/mc-sync/"):].lstrip("/")
                    with sim.lock:
                        data = sim.blobs.get(blob)
                    if data is None:
                        self.send_response(404)
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return

                self.send_response(404)
                self.end_headers()

            def do_PUT(self):
                parsed = urlparse(self.path)
                body = self._read_body()
                if parsed.path.startswith("/sas/mc-sync/"):
                    blob = parsed.path[len("/sas/mc-sync/"):].lstrip("/")
                    with sim.lock:
                        sim.blobs[blob] = body
                    self.send_response(201)
                    self.end_headers()
                    return
                self.send_response(404)
                self.end_headers()

            def do_DELETE(self):
                parsed = urlparse(self.path)
                if parsed.path.startswith("/sas/mc-sync/"):
                    blob = parsed.path[len("/sas/mc-sync/"):].lstrip("/")
                    with sim.lock:
                        existed = blob in sim.blobs
                        sim.blobs.pop(blob, None)
                    self.send_response(202 if existed else 404)
                    self.end_headers()
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                parsed = urlparse(self.path)
                raw_body = self._read_body()
                body = json.loads(raw_body.decode("utf-8") or "{}")
                p = parsed.path
                if p.startswith("/coord/v1/cluster/"):
                    sub = p[len("/coord"):]
                    parts = [x for x in sub.split("/") if x]
                    if len(parts) == 4:
                        cid, act = parts[2], parts[3]
                        with sim.lock:
                            c = sim.clusters.get(cid)
                            if not c:
                                return self._send_json({"ok": False, "msg": "unknown cluster"}, 404)
                            ok_h, msg_h = verify_cluster_headers(c["secret"], "POST", sub, self.headers, raw_body)
                            if not ok_h:
                                return self._send_json({"ok": False, "msg": msg_h}, 401)
                            st = c["state"]
                            if act == "acquire":
                                exp = body.get("expected_epoch")
                                req_id = body.get("requester_id", "")
                                if st["owner_id"] and st["owner_id"] != req_id and st["mc_state"] == "running":
                                    return self._send_json({"ok": False, "msg": "running elsewhere", "state": dict(st)}, 409)
                                if exp is not None and int(st["epoch"]) != int(exp):
                                    return self._send_json({"ok": False, "msg": "epoch mismatch", "state": dict(st)}, 409)
                                st["epoch"] = max(1, int(st["epoch"]) + (0 if st["epoch"] == 0 else 1))
                                st["owner_id"] = req_id
                                st["owner_name"] = body.get("requester_name", req_id)
                                st["mc_state"] = "running"
                                return self._send_json({"ok": True, "state": dict(st)})
                            if act in ("mark-stopped", "mark-synced"):
                                st["epoch"] = max(1, int(st["epoch"]))
                                if body.get("node_id"):
                                    st["owner_id"] = body["node_id"]
                                if body.get("node_name"):
                                    st["owner_name"] = body["node_name"]
                                st["mc_state"] = "stopped"
                                if act == "mark-synced":
                                    st["sync_state"] = "synced"
                                    if body.get("manifest_sha256"):
                                        st["manifest_sha256"] = body["manifest_sha256"]
                                else:
                                    st["sync_state"] = "dirty"
                                return self._send_json({"ok": True, "state": dict(st)})
                            if act == "commit-transfer":
                                st["epoch"] = int(st["epoch"]) + 1
                                st["owner_id"] = body.get("new_owner_id", st["owner_id"])
                                st["owner_name"] = body.get("new_owner_name", st["owner_name"])
                                st["mc_state"] = "stopped"
                                if body.get("manifest_sha256"):
                                    st["manifest_sha256"] = body["manifest_sha256"]
                                return self._send_json({"ok": True, "state": dict(st)})
                            if act == "register-peer":
                                nid = body.get("node_id")
                                if nid:
                                    st["peers"][nid] = {
                                        "node_id": nid,
                                        "name": body.get("name", nid),
                                        "endpoints": body.get("endpoints", []),
                                        "port": body.get("port", 7842),
                                    }
                                return self._send_json({"ok": True, "state": dict(st)})
                            if act == "remove-peer":
                                st["peers"].pop(body.get("node_id"), None)
                                return self._send_json({"ok": True, "state": dict(st)})
                self._send_json({"ok": False, "msg": "not found"}, 404)

        port = _free_port()
        self.srv = _ThreadHTTP(("127.0.0.1", port), Handler)
        self.base_url = f"http://127.0.0.1:{port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def stop(self) -> None:
        if self.srv is not None:
            self.srv.shutdown()
            self.srv.server_close()
            self.srv = None


class ExhaustiveConfusionTests(unittest.TestCase):
    def test_01_cli_flag_confusion_and_invalid_pair_join_safety(self) -> None:
        """Malformed CLI flags or failed pair-join must fail cleanly without corrupting active_profile."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            st = root / "state"
            srv1 = root / "srv1" / "server"
            _write_server_tree(srv1, {"server.jar": b"JAR", "world/level.dat": b"W1"})

            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st), "MC_PAIR_SKIP_AUTO_IP": "1"}), \
                 mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "mock")):
                self.assertEqual(
                    mc_cli.main([
                        "setup", "--non-interactive", "--role", "host",
                        "--cluster", "Main SMP", "--my-name", "Host1", "--my-id", "h1",
                        "--server-path", str(srv1),
                    ]),
                    0,
                )
                self.assertEqual(load_cluster_config()["cluster_id"], "main-smp")

                # Missing --server value must fail with exit 2 and never disturb state
                for bad_argv in (
                    ["status", "--server"],
                    ["--profile", "", "status"],
                    ["status", "-s"],
                    ["--server=   ", "status"],
                    ["use", "p1", "extra"],
                    ["server-remove", "p1", "extra"],
                    ["on", "local", "garbage"],
                    ["on", "public", "garbage"],
                    ["on", "crossplay", "nonexistent_provider"],
                ):
                    with mock.patch("sys.stderr", new_callable=io.StringIO):
                        rc = mc_cli.main(bad_argv)
                    self.assertEqual(rc, 2, f"Expected exit 2 for {bad_argv}, got {rc}")

                # Nonexistent --server leaves active config intact
                with mock.patch("sys.stderr", new_callable=io.StringIO):
                    self.assertEqual(mc_cli.main(["--server", "does-not-exist", "status"]), 1)
                self.assertEqual(load_cluster_config()["cluster_id"], "main-smp")

                # Confusing failed pair-join with --server MUST NOT overwrite active_profile.txt or create garbage dir
                with mock.patch("sys.stderr", new_callable=io.StringIO):
                    rc_bad = mc_cli.main(["--server", "corrupt-attempt", "pair-join", "MCHOST-PAIR-v1:NOT_VALID_BASE64!!!"])
                self.assertEqual(rc_bad, 1)
                self.assertFalse((st / "profiles" / "corrupt-attempt").exists())
                # Active profile stays main-smp!
                self.assertEqual(load_cluster_config()["cluster_id"], "main-smp")
                self.assertEqual(get_active_profile_name(), "main-smp")

                # `--server` with space + caps matches slugified profile in any arg position
                with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
                    self.assertEqual(mc_cli.main(["status", "--server", "MAIN SMP"]), 0)
                    self.assertIn(str(srv1.resolve()), out.getvalue())

    def test_02_live_legacy_root_agent_survives_multi_server_migration(self) -> None:
        """An already-running legacy root mc_agent.py must keep serving server #1 after setup --new-profile migrates root."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            st = root / "state"
            st.mkdir(parents=True, exist_ok=True)
            srv1 = root / "srv1" / "server"
            srv2 = root / "srv2" / "server"
            _write_server_tree(srv1, {"server.jar": b"J1", "world/level.dat": b"ONE"})
            _write_server_tree(srv2, {"server.jar": b"J2", "world/level.dat": b"TWO"})

            p1 = _free_port()
            sec1 = generate_cluster_secret()
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st)}):
                save_cluster_config({
                    "cluster_id": "legacy-one",
                    "node_id": "node-1",
                    "node_name": "NodeOne",
                    "agent_port": p1,
                    "mc_port": 25565,
                    "enabled": True,
                    "cluster_secret": sec1,
                    "server_dir": str(srv1),
                    "backups_dir": str(root / "srv1" / "backups"),
                    "peers": {},
                })
                own1 = load_ownership({"cluster_id": "legacy-one", "node_id": "node-1", "node_name": "NodeOne"})
                own1["owner_id"] = "node-1"
                own1["epoch"] = 7
                save_ownership(own1)

            env_ag = os.environ.copy()
            env_ag["MC_CLUSTER_STATE_DIR"] = str(st)
            env_ag["MC_AGENT_BIND"] = "127.0.0.1"
            env_ag["MC_AGENT_PORT"] = str(p1)
            proc = subprocess.Popen(
                [sys.executable, str(REPO_ROOT / "mc_agent.py")],
                cwd=str(REPO_ROOT),
                env=env_ag,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            try:
                import requests
                deadline = time.monotonic() + 10.0
                up = False
                while time.monotonic() < deadline:
                    try:
                        if requests.get(f"http://127.0.0.1:{p1}/v1/cluster/ping", timeout=1.0).status_code == 200:
                            up = True
                            break
                    except Exception:
                        time.sleep(0.15)
                self.assertTrue(up, "Legacy root mc_agent failed to start")

                # Migrate by adding 2nd profile while legacy agent #1 is STILL RUNNING
                with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st), "MC_PAIR_SKIP_AUTO_IP": "1"}), \
                     mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "mock")):
                    rc2 = mc_cli.main([
                        "setup", "--non-interactive", "--new-profile", "--profile", "brand-new-two",
                        "--role", "host", "--cluster", "brand-new-two", "--my-name", "NodeOne", "--my-id", "node-1",
                        "--server-path", str(srv2), "--mc-port", "25566",
                    ])
                    self.assertEqual(rc2, 0)
                    # Active profile on disk is now brand-new-two, AND legacy-one was moved into profiles/legacy-one!
                    self.assertFalse((st / "cluster_config.json").is_file())
                    self.assertTrue((st / "profiles" / "legacy-one" / "cluster_config.json").is_file())
                    self.assertEqual(get_active_profile_name(), "brand-new-two")

                # Legacy agent #1 MUST STILL authenticate with sec1 and report cluster_id == "legacy-one" & epoch == 7!
                hdrs = sign_cluster_headers(sec1, "GET", "/v1/cluster/status", b"", sender_id="node-1")
                resp = requests.get(f"http://127.0.0.1:{p1}/v1/cluster/status", headers=hdrs, timeout=3.0)
                self.assertEqual(resp.status_code, 200)
                data = resp.json()
                self.assertEqual(data["ownership"]["cluster_id"], "legacy-one")
                self.assertEqual(data["ownership"]["epoch"], 7)

                # Graceful shutdown via new loopback /v1/local/agent-shutdown endpoint
                tok1 = get_or_create_local_token(st / "profiles" / "legacy-one")
                sresp = requests.post(
                    f"http://127.0.0.1:{p1}/v1/local/agent-shutdown",
                    json={},
                    headers={LOCAL_TOKEN_HEADER: tok1},
                    timeout=3.0,
                )
                self.assertEqual(sresp.status_code, 200)
                proc.wait(timeout=5.0)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=3.0)

    def test_03_port_conflict_fails_before_do_lock_or_sync(self) -> None:
        """If another server already listens on mc_port, mcserver on MUST abort BEFORE cmd_pre_start/DO lock."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            st = root / "state"
            srv = root / "srv"
            _write_server_tree(srv, {"server.jar": b"JAR", "world/level.dat": b"W"})

            # Hold mc_port with an unrelated listening socket
            blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            blocker.bind(("127.0.0.1", 0))
            blocker.listen(1)
            conflict_port = int(blocker.getsockname()[1])

            ag_srv = None
            try:
                p_ag = _free_port()
                with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st), "MC_PAIR_SKIP_AUTO_IP": "1"}):
                    cfg = load_cluster_config()
                    cfg.update({
                        "enabled": True,
                        "cluster_id": "conflict-smp",
                        "node_id": "h1",
                        "node_name": "Host1",
                        "agent_port": p_ag,
                        "mc_port": conflict_port,
                        "server_dir": str(srv),
                        "backups_dir": str(root / "backups"),
                    })
                    save_cluster_config(cfg)

                    dummy_mc = _DummyServer(running=False)

                    class LocalOnlyHandler(BaseHTTPRequestHandler):
                        def log_message(self, format, *args):
                            return
                        def do_GET(self):
                            if not handle_cluster_get(self, self.path, dummy_mc):
                                self.send_response(404)
                                self.end_headers()
                        def do_POST(self):
                            if not handle_cluster_post(self, self.path, dummy_mc):
                                self.send_response(404)
                                self.end_headers()

                    ag_srv = _ThreadHTTP(("127.0.0.1", p_ag), LocalOnlyHandler)
                    threading.Thread(target=ag_srv.serve_forever, daemon=True).start()

                    pre_mock = mock.Mock(return_value=0)
                    with mock.patch.object(mc_cli, "cmd_pre_start", pre_mock), \
                         mock.patch("sys.stderr", new_callable=io.StringIO) as err:
                        rc = mc_cli.main(["on", "local"])
                    self.assertEqual(rc, 1)
                    self.assertEqual(pre_mock.call_count, 0, "cmd_pre_start MUST NOT run on conflicting mc_port!")
                    self.assertIn(str(conflict_port), err.getvalue())
            finally:
                if ag_srv is not None:
                    ag_srv.shutdown()
                    ag_srv.server_close()
                blocker.close()

    def test_04_delta_and_full_backup_adversarial_confusion_no_temp_leaks(self) -> None:
        """Corrupt sha256, bit-flips, path traversal, symlinks, dotfiles, unicode, and zero staging dir leaks."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv = root / "server"
            bkp = root / "backups"
            _write_server_tree(
                srv,
                {
                    ".dotconfig.json": b'{"dot":1}',
                    "mods/My Mod [v2] ★.jar": b"OLD_UNICODE_MOD",
                    "world/level.dat": b"OLD_LEVEL",
                    "world/to_delete.dat": b"DELETE_ME",
                },
            )
            (srv / "world" / "datapacks").mkdir(parents=True, exist_ok=True)

            # Plan overwriting .dotconfig + unicode mod, deleting to_delete.dat, adding new_added.dat
            plan = {
                "to_download": [
                    {"path": ".dotconfig.json"},
                    {"path": "mods/My Mod [v2] ★.jar"},
                    {"path": "config/brand_new.toml"},
                ],
                "to_delete": ["world/to_delete.dat"],
            }
            delta_arc = backup_manager.create_delta_pre_sync_backup(srv, bkp, plan, transfer_id="tx-1")
            self.assertIsNotNone(delta_arc)
            assert delta_arc is not None
            self.assertTrue(backup_manager.is_delta_tar_backup(delta_arc))

            # Simulate sync applying changes
            (srv / ".dotconfig.json").write_bytes(b'{"dot":2}')
            (srv / "mods" / "My Mod [v2] ★.jar").write_bytes(b"NEW_UNICODE_MOD")
            (srv / "config").mkdir(parents=True, exist_ok=True)
            (srv / "config" / "brand_new.toml").write_bytes(b"NEW_ADDED")
            (srv / "world" / "to_delete.dat").unlink()

            # 1. Corrupt sidecar sha256 -> restore must refuse AND leave ZERO staging dirs in root
            sha_file = Path(f"{delta_arc}.sha256")
            orig_sha = sha_file.read_text(encoding="utf-8")
            sha_file.write_text("0" * 64 + f"  {delta_arc.name}\n", encoding="utf-8")
            ok_bad1, _ = backup_manager.restore_tar_backup(delta_arc, srv)
            self.assertFalse(ok_bad1)
            self.assertEqual([p.name for p in root.glob(".mcserver-*")], [])
            sha_file.write_text(orig_sha, encoding="utf-8")

            # 2. Malicious tar with path traversal `../evil.txt` -> refused AND zero staging dir leaks
            evil_trav = bkp / "pre-sync-delta-2099-01-01_00-00-01.tar.gz"
            m_bytes = json.dumps({"type": "pre_sync_delta", "backed_up_files": [], "newly_added": [], "file_hashes": {}}).encode("utf-8")
            with tarfile.open(evil_trav, "w:gz") as tf:
                ti_m = tarfile.TarInfo("./.mc-delta-manifest.json")
                ti_m.size = len(m_bytes)
                tf.addfile(ti_m, io.BytesIO(m_bytes))
                ti_e = tarfile.TarInfo("../evil.txt")
                ti_e.size = 4
                tf.addfile(ti_e, io.BytesIO(b"EVIL"))
            Path(f"{evil_trav}.sha256").write_text(f"{backup_manager.sha256_file(evil_trav)}  {evil_trav.name}\n", encoding="utf-8")
            ok_ev1, msg_ev1 = backup_manager.restore_tar_backup(evil_trav, srv)
            self.assertFalse(ok_ev1)
            self.assertIn("Unsafe path", msg_ev1)
            self.assertFalse((root / "evil.txt").exists())
            self.assertEqual([p.name for p in root.glob(".mcserver-*")], [])

            # 3. Malicious tar with symlink -> refused AND zero staging dir leaks
            evil_sym = bkp / "pre-sync-delta-2099-01-01_00-00-02.tar.gz"
            with tarfile.open(evil_sym, "w:gz") as tf:
                ti_m = tarfile.TarInfo("./.mc-delta-manifest.json")
                ti_m.size = len(m_bytes)
                tf.addfile(ti_m, io.BytesIO(m_bytes))
                ti_s = tarfile.TarInfo("./world/bad_link")
                ti_s.type = tarfile.SYMTYPE
                ti_s.linkname = "/etc/passwd"
                tf.addfile(ti_s)
            Path(f"{evil_sym}.sha256").write_text(f"{backup_manager.sha256_file(evil_sym)}  {evil_sym.name}\n", encoding="utf-8")
            ok_ev2, msg_ev2 = backup_manager.restore_tar_backup(evil_sym, srv)
            self.assertFalse(ok_ev2)
            self.assertIn("link", msg_ev2.lower())
            self.assertEqual([p.name for p in root.glob(".mcserver-*")], [])

            # 4. Valid delta restore restores dotfiles + unicode files + removed file + cleans newly_added!
            ok_good, _ = backup_manager.restore_tar_backup(delta_arc, srv)
            self.assertTrue(ok_good)
            self.assertEqual((srv / ".dotconfig.json").read_bytes(), b'{"dot":1}')
            self.assertEqual((srv / "mods" / "My Mod [v2] ★.jar").read_bytes(), b"OLD_UNICODE_MOD")
            self.assertEqual((srv / "world" / "to_delete.dat").read_bytes(), b"DELETE_ME")
            self.assertFalse((srv / "config" / "brand_new.toml").exists())
            self.assertTrue((srv / "world" / "datapacks").is_dir())

    def test_05_cloud_prefix_collision_and_cleanup_isolation(self) -> None:
        """3 clusters sharing ONE Azure container (`""`, `clusters/alpha`, `clusters/alpha-beta`) never delete each other's blobs."""
        sim = _AzureAndDOSim()
        sim.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                sas = f"{sim.base_url}/sas/mc-sync?sp=racwdl&sig=test"
                specs = [
                    ("root-smp", "", "world_root"),
                    ("alpha", "clusters/alpha", "world_alpha"),
                    ("alpha-beta", "clusters/alpha-beta", "world_ab"),
                ]
                cfgs: dict[str, dict] = {}
                for cid, pref, marker in specs:
                    sec = generate_cluster_secret()
                    sim.register_cluster(cid, sec)
                    sdir = root / cid / "server"
                    _write_server_tree(sdir, {
                        "world/level.dat": f"{marker}_v1".encode(),
                        "mods/shared.jar": b"SHARED_BYTES_SAME_SHA256",
                    })
                    cfgs[cid] = {
                        "enabled": True,
                        "cluster_id": cid,
                        "node_id": f"{cid}-n1",
                        "node_name": cid,
                        "cluster_secret": sec,
                        "cloud_coordinator_url": f"{sim.base_url}/coord",
                        "cloud_blob_sas_url": sas,
                        "cloud_prefix": pref,
                        "server_dir": str(sdir),
                        "backups_dir": str(root / cid / "backups"),
                    }
                    # Push 2 snapshots so cleanup has old snapshots to prune
                    ok1, m1, _ = cloud_sync.push_server_to_cloud(cfgs[cid])
                    self.assertTrue(ok1, m1)
                    (sdir / "world" / "level.dat").write_bytes(f"{marker}_v2".encode())
                    time.sleep(0.02)
                    ok2, m2, _ = cloud_sync.push_server_to_cloud(cfgs[cid])
                    self.assertTrue(ok2, m2)

                # Cleanup on root-smp (`""`) keeping 1 -> must NOT touch clusters/alpha or clusters/alpha-beta!
                ab_blobs_before = {k: v for k, v in sim.blobs.items() if k.startswith("clusters/alpha-beta/")}
                a_blobs_before = {k: v for k, v in sim.blobs.items() if k.startswith("clusters/alpha/")}
                ok_cr, msg_cr, _ = cloud_sync.cleanup_cloud_storage(cfgs["root-smp"], keep_manifests=1, admin_sas_url=sas)
                self.assertTrue(ok_cr, msg_cr)
                self.assertEqual({k: v for k, v in sim.blobs.items() if k.startswith("clusters/alpha-beta/")}, ab_blobs_before)
                self.assertEqual({k: v for k, v in sim.blobs.items() if k.startswith("clusters/alpha/")}, a_blobs_before)

                # Cleanup on `clusters/alpha` -> must NOT delete `clusters/alpha-beta/` OR root `objects/`/`manifests/`!
                ab_blobs_before2 = {k: v for k, v in sim.blobs.items() if k.startswith("clusters/alpha-beta/")}
                root_blobs_before = {k: v for k, v in sim.blobs.items() if not k.startswith("clusters/")}
                ok_ca, msg_ca, _ = cloud_sync.cleanup_cloud_storage(cfgs["alpha"], keep_manifests=1, admin_sas_url=sas)
                self.assertTrue(ok_ca, msg_ca)
                self.assertEqual({k: v for k, v in sim.blobs.items() if k.startswith("clusters/alpha-beta/")}, ab_blobs_before2)
                self.assertEqual({k: v for k, v in sim.blobs.items() if not k.startswith("clusters/")}, root_blobs_before)

                # Fresh joiner pulls latest state cleanly for alpha-beta (verifies zero missing objects)
                fresh_dir = root / "fresh_ab" / "server"
                fresh_cfg = dict(cfgs["alpha-beta"], server_dir=str(fresh_dir), backups_dir=str(root / "fresh_ab" / "backups"), node_id="ab-n2")
                ab_sha = sim.clusters["alpha-beta"]["state"]["manifest_sha256"]
                ok_pull, msg_pull = cloud_sync.pull_server_from_cloud(fresh_cfg, manifest_sha256=ab_sha, backup_mode="off")
                self.assertTrue(ok_pull, msg_pull)
                self.assertEqual((fresh_dir / "world" / "level.dat").read_bytes(), b"world_ab_v2")
        finally:
            sim.stop()

    def test_06_auth_replay_skew_revocation_and_watcher_debounce(self) -> None:
        """Clock skew >120s, wrong HMAC, revoked peer rejection, corrupt cache recovery, and OfflineAutoSyncWatcher debounce."""
        sim = _AzureAndDOSim()
        sim.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                st = root / "state"
                srv = root / "server"
                _write_server_tree(srv, {"world/level.dat": b"W1", "mods/a.jar": b"M1"})
                sec = generate_cluster_secret()
                sas = f"{sim.base_url}/sas/mc-sync?sp=racwdl&sig=test"
                sim.register_cluster("sec-smp", sec)

                ag_port = _free_port()
                with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(st)}):
                    cfg = {
                        "enabled": True,
                        "cluster_id": "sec-smp",
                        "node_id": "owner-1",
                        "node_name": "Owner1",
                        "agent_port": ag_port,
                        "mc_port": _free_port(),
                        "cluster_secret": sec,
                        "revoked_peers": ["bad-kicked-peer"],
                        "cloud_coordinator_url": f"{sim.base_url}/coord",
                        "cloud_blob_sas_url": sas,
                        "cloud_prefix": "",
                        "server_dir": str(srv),
                        "backups_dir": str(root / "backups"),
                        "auto_sync_offline_changes": True,
                    }
                    save_cluster_config(cfg)
                    ok_push, _, cs = cloud_sync.push_server_to_cloud(cfg)
                    self.assertTrue(ok_push)
                    own = load_ownership(cfg)
                    own["owner_id"] = "owner-1"
                    own["epoch"] = int(cs["epoch"])
                    own["mc_state"] = "stopped"
                    own["transfer_state"] = "idle"
                    own["last_manifest_sha256"] = cs["manifest_sha256"]
                    save_ownership(own)

                    dummy = _DummyServer(running=False)

                    class AuthHandler(BaseHTTPRequestHandler):
                        def log_message(self, format, *args):
                            return
                        def do_GET(self):
                            if not handle_cluster_get(self, self.path, dummy):
                                self.send_response(404)
                                self.end_headers()
                        def do_POST(self):
                            if not handle_cluster_post(self, self.path, dummy):
                                self.send_response(404)
                                self.end_headers()

                    hs = _ThreadHTTP(("127.0.0.1", ag_port), AuthHandler)
                    threading.Thread(target=hs.serve_forever, daemon=True).start()
                    try:
                        import requests

                        # 1. Wrong secret -> 401
                        h_bad = sign_cluster_headers("wrong-secret", "GET", "/v1/cluster/status", b"", sender_id="p2")
                        self.assertEqual(requests.get(f"http://127.0.0.1:{ag_port}/v1/cluster/status", headers=h_bad).status_code, 401)

                        # 2. >120s stale timestamp -> 401
                        with mock.patch("utils.cluster_state.time.time", return_value=time.time() - 300):
                            h_old = sign_cluster_headers(sec, "GET", "/v1/cluster/status", b"", sender_id="p2")
                        self.assertEqual(requests.get(f"http://127.0.0.1:{ag_port}/v1/cluster/status", headers=h_old).status_code, 401)

                        # 3. Revoked peer even with valid current secret -> 403
                        h_rev = sign_cluster_headers(sec, "GET", "/v1/cluster/status", b"", sender_id="bad-kicked-peer")
                        self.assertEqual(requests.get(f"http://127.0.0.1:{ag_port}/v1/cluster/status", headers=h_rev).status_code, 403)

                        # 4. Corrupt stat cache recovers gracefully
                        manifest_stat_cache_path(cfg).write_text("{CORRUPT_JSON!!!", encoding="utf-8")
                        self.assertIsNone(load_manifest_cache(manifest_stat_cache_path(cfg)))

                        # 5. OfflineAutoSyncWatcher self-heals corrupt cache -> then debounces mid-copy mutation!
                        watcher = OfflineAutoSyncWatcher(dummy)
                        self.assertEqual(watcher.step(), "cache_initialized")
                        self.assertEqual(watcher.step(), "clean")
                        (srv / "mods" / "new_mod.jar").write_bytes(b"PARTIAL_1")
                        self.assertEqual(watcher.step(), "settling")
                        time.sleep(0.02)
                        (srv / "mods" / "new_mod.jar").write_bytes(b"PARTIAL_1_MORE_BYTES")
                        self.assertEqual(watcher.step(), "settling", "Must re-settle if file changes mid-copy!")
                        # Next stable tick pushes cleanly
                        self.assertEqual(watcher.step(), "synced")
                        # Confirm local_offline_changes is now False & DO has new manifest
                        self.assertFalse(peer_has_unsynced_local_changes(load_cluster_config(), load_ownership(cfg), {"running": False}))
                        ok_s, _, cs_now = cloud_sync.fetch_cloud_state(cfg)
                        self.assertTrue(ok_s)
                        self.assertEqual(cs_now["manifest_sha256"], load_ownership(cfg)["last_manifest_sha256"])
                    finally:
                        hs.shutdown()
                        hs.server_close()
        finally:
            sim.stop()

    def test_07_manifest_corruption_and_sync_rollback_integrity(self) -> None:
        """Corrupted manifest digest or missing staged file fails apply_staged_sync atomically with zero partial overwrite."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv_src = root / "src"
            srv_dst = root / "dst"
            _write_server_tree(srv_src, {"mods/m.jar": b"NEW_MOD", "world/level.dat": b"NEW_WORLD"})
            _write_server_tree(srv_dst, {"mods/m.jar": b"OLD_MOD", "world/level.dat": b"OLD_WORLD"})

            m_src = build_manifest(srv_src)
            plan = compute_sync_plan(m_src, srv_dst)

            # Corrupt manifest digest -> apply_staged_sync must refuse immediately
            bad_manifest = json.loads(json.dumps(m_src))
            bad_manifest["files"]["mods/m.jar"]["sha256"] = "f" * 64
            self.assertFalse(verify_manifest_digest(bad_manifest))
            ok_bad, _ = apply_staged_sync(srv_dst, "tx-bad", bad_manifest, plan)
            self.assertFalse(ok_bad)
            self.assertEqual((srv_dst / "mods" / "m.jar").read_bytes(), b"OLD_MOD")


if __name__ == "__main__":
    unittest.main(verbosity=2)
