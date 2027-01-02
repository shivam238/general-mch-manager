from __future__ import annotations

import io
import json
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _clean_env(tmp: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["HOME"] = str(tmp / "home")
    env["XDG_STATE_HOME"] = str(tmp / "xdg_state")
    env["XDG_DATA_HOME"] = str(tmp / "xdg_data")
    env["XDG_CONFIG_HOME"] = str(tmp / "xdg_config")
    env["LOCALAPPDATA"] = str(tmp / "localappdata")
    env["APPDATA"] = str(tmp / "appdata")
    for k in ("MC_BASE_STATE_DIR", "MC_CLUSTER_STATE_DIR", "MC_SERVER_PROFILE", "MC_AGENT_PINNED_PROFILE"):
        env.pop(k, None)
    return env


class ExtremeAuditBatch1Tests(unittest.TestCase):
    def test_cmd_server_remove_shuts_down_agent_before_deleting_profile_dir(self):
        from utils.cli_status import cmd_server_remove
        from utils.cluster_state import get_or_create_local_token, save_cluster_config, set_active_profile_name

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            env = _clean_env(tmp)
            with mock.patch.dict(os.environ, env, clear=True):
                set_active_profile_name("alpha")
                os.environ["MC_SERVER_PROFILE"] = "alpha"
                cfg = save_cluster_config({
                    "enabled": True,
                    "profile_name": "alpha",
                    "cluster_id": "alpha",
                    "node_id": "node-a",
                    "node_name": "Node A",
                    "server_dir": str(tmp / "srv"),
                    "backups_dir": str(tmp / "bkp"),
                    "agent_port": 17842,
                })
                pdir = Path(cfg["server_dir"]).parent
                pdir.mkdir(parents=True, exist_ok=True)
                state_dir = Path(env["LOCALAPPDATA"] if os.name == "nt" else env["XDG_STATE_HOME"]) / "mc-host-manager" / "profiles" / "alpha"
                get_or_create_local_token(state_dir)

                seen_order: list[tuple[str, bool]] = []

                def fake_local_post(c, path, body=None, timeout=5.0, token=None):
                    seen_order.append((path, state_dir.exists()))
                    return 200, {"ok": True}

                with mock.patch("mc_cli._local_post", side_effect=fake_local_post), \
                     mock.patch("utils.cli_status._agent_alive_dir", side_effect=[True, False]), \
                     mock.patch("utils.cli_status._profile_running", return_value=False):
                    rc = cmd_server_remove(["alpha"])

                self.assertEqual(rc, 0)
                self.assertEqual(seen_order, [("/v1/local/agent-shutdown", True)])
                self.assertFalse(state_dir.exists())

    def test_cmd_pre_start_releases_cloud_lease_and_clears_op_on_pull_failure(self):
        from utils.cli_cluster import cmd_pre_start
        from utils.cluster_state import save_cluster_config, save_ownership

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            srv = tmp / "srv"
            (srv / "world").mkdir(parents=True)
            (srv / "server.properties").write_text("server-port=25565\n", encoding="utf-8")

            with mock.patch.dict(os.environ, _clean_env(tmp), clear=True):
                os.environ["MC_CLUSTER_STATE_DIR"] = str(tmp / "state")
                os.environ["MC_SKIP_ENSURE_AGENT"] = "1"
                cfg = save_cluster_config({
                    "enabled": True,
                    "cluster_id": "cid-lease-clean",
                    "cluster_secret": "s" * 32,
                    "node_id": "node-b",
                    "node_name": "Node B",
                    "server_dir": str(srv),
                    "backups_dir": str(tmp / "bkp"),
                    "cloud_coordinator_url": "https://worker.example",
                    "cloud_storage_type": "s3",
                    "cloud_s3_endpoint": "https://s3.example",
                    "cloud_s3_bucket": "bkt",
                    "cloud_s3_access_key": "AK",
                    "cloud_s3_secret_key": "SK",
                })
                save_ownership({
                    "cluster_id": "cid-lease-clean",
                    "owner_id": "node-a",
                    "epoch": 2,
                    "mc_state": "stopped",
                })
                cloud_st = {
                    "epoch": 3,
                    "owner_id": "node-a",
                    "owner_name": "Node A",
                    "mc_state": "stopped",
                    "sync_state": "synced",
                    "manifest_sha256": "a" * 64,
                }
                with mock.patch("mc_cli.query_peers_parallel", return_value=[]), \
                     mock.patch("utils.handover.finalize_pending_cloud_commit", return_value=(True, "ok", {})), \
                     mock.patch("mc_cli.fetch_cloud_state", return_value=(True, "ok", cloud_st)), \
                     mock.patch("mc_cli.reserve_cloud_start", return_value=(True, "ok", {})), \
                     mock.patch("mc_cli.pull_server_from_cloud", return_value=(False, "network down")), \
                     mock.patch("mc_cli.release_cloud_reservation") as m_rel, \
                     mock.patch("mc_cli._set_local_operation") as m_op:
                    rc = cmd_pre_start(cfg)

                self.assertEqual(rc, 1)
                m_rel.assert_called_once_with(cfg)
                self.assertTrue(any(c.args[1] == "idle" for c in m_op.call_args_list), m_op.call_args_list)

    def test_self_update_refuses_when_other_profile_is_paused(self):
        import mc_cli
        from utils.cluster_state import save_cluster_config, save_ownership, set_active_profile_name

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            with mock.patch.dict(os.environ, _clean_env(tmp), clear=True):
                set_active_profile_name("alpha")
                os.environ["MC_SERVER_PROFILE"] = "alpha"
                srv_a = tmp / "alpha" / "srv"
                srv_a.mkdir(parents=True)
                save_cluster_config({
                    "enabled": True,
                    "profile_name": "alpha",
                    "cluster_id": "alpha",
                    "node_id": "node-a",
                    "server_dir": str(srv_a),
                    "backups_dir": str(tmp / "alpha" / "bkp"),
                    "mc_port": 25565,
                    "agent_port": 17843,
                })
                save_ownership({"cluster_id": "alpha", "owner_id": "node-a", "mc_state": "paused"})

                set_active_profile_name("beta")
                os.environ["MC_SERVER_PROFILE"] = "beta"
                srv_b = tmp / "beta" / "srv"
                srv_b.mkdir(parents=True)
                cfg_b = save_cluster_config({
                    "enabled": True,
                    "profile_name": "beta",
                    "cluster_id": "beta",
                    "node_id": "node-b",
                    "server_dir": str(srv_b),
                    "backups_dir": str(tmp / "beta" / "bkp"),
                    "mc_port": 25566,
                    "agent_port": 17844,
                })
                save_ownership({"cluster_id": "beta", "owner_id": "node-b", "mc_state": "stopped"})

                with mock.patch("mc_cli.inspect_minecraft_runtime", return_value={"running": False}), \
                     mock.patch("utils.cli_lifecycle._exec_temp_script") as m_exec:
                    rc = mc_cli.cmd_self_update(cfg_b)
                self.assertEqual(rc, 1)
                self.assertFalse(m_exec.called)

    def test_cluster_peer_join_and_leave_reject_sender_impersonation_and_local_stop_fails_fast(self):
        from utils.cluster_api import handle_cluster_post
        from utils.cluster_state import get_or_create_local_token, save_cluster_config, sign_cluster_headers

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            srv = tmp / "srv"
            srv.mkdir()
            with mock.patch.dict(os.environ, _clean_env(tmp), clear=True):
                os.environ["MC_CLUSTER_STATE_DIR"] = str(tmp / "state")
                secret = "sec-" + "b" * 32
                save_cluster_config({
                    "enabled": True,
                    "cluster_id": "cid-auth",
                    "cluster_secret": secret,
                    "node_id": "node-a",
                    "node_name": "Node A",
                    "server_dir": str(srv),
                    "backups_dir": str(tmp / "bkp"),
                    "peers": {"node-c": {"name": "Node C", "endpoints": ["100.1.1.3:7842"]}},
                })
                for endpoint, payload in (
                    ("/v1/cluster/peer-join", {"node_id": "node-c", "endpoints": ["100.9.9.9:7842"]}),
                    ("/v1/cluster/peer-leave", {"node_id": "node-c"}),
                ):
                    raw_body = json.dumps(payload).encode("utf-8")
                    hdrs = sign_cluster_headers(secret, "POST", endpoint, raw_body, sender_id="node-b")
                    hdrs["Content-Length"] = str(len(raw_body))
                    written = io.BytesIO()
                    h = mock.MagicMock()
                    h.headers = hdrs
                    h.rfile = io.BytesIO(raw_body)
                    h.wfile = written
                    handled = handle_cluster_post(h, endpoint, mock.MagicMock())
                    self.assertTrue(handled)
                    h.send_response.assert_called_with(403)

                # Verify /v1/local/stop fails fast 409 on unmanaged external process
                tok = get_or_create_local_token()
                written_stop = io.BytesIO()
                h_stop = mock.MagicMock()
                h_stop.client_address = ("127.0.0.1", 50001)
                h_stop.headers = {"Host": "127.0.0.1:7842", "X-MC-Local-Token": tok, "Content-Length": "2"}
                h_stop.rfile = io.BytesIO(b"{}")
                h_stop.wfile = written_stop
                fake_mc = mock.MagicMock()
                fake_mc.is_running.return_value = False
                with mock.patch("utils.cluster_api.inspect_minecraft_runtime", return_value={"running": True}), \
                     mock.patch("utils.cluster_api.wait_for_minecraft_stopped") as m_wait:
                    handled = handle_cluster_post(h_stop, "/v1/local/stop", fake_mc)
                self.assertTrue(handled)
                h_stop.send_response.assert_called_with(409)
                self.assertFalse(m_wait.called)

    def test_server_controller_eula_spacing_and_fast_stop_on_dead_proc(self):
        from utils.server_controller import ServerController

        with tempfile.TemporaryDirectory() as td:
            srv = Path(td)
            (srv / "eula.txt").write_text("# comment\neula = false # decline\n", encoding="utf-8")
            sc = ServerController()
            ok, msg = sc.start(srv, "server.jar", "-Xmx1G")
            self.assertFalse(ok)
            self.assertIn("EULA", msg)

            fake_proc = mock.MagicMock()
            fake_proc.poll.return_value = 0
            sc.proc = fake_proc
            t0 = time.monotonic()
            stopped = sc.stop(timeout_seconds=10.0)
            elapsed = time.monotonic() - t0
            self.assertTrue(stopped)
            self.assertLess(elapsed, 1.0)

    def test_pairing_validation_ipv6_endpoints_and_leave_cleanup(self):
        import argparse
        from utils.cli_pairing import _format_endpoint, cmd_leave, cmd_pair_init, cmd_pair_join, cmd_peer_add
        from utils.cluster_state import load_ownership, save_cluster_config, save_ownership

        self.assertEqual(_format_endpoint("fd7a:115c:a1e0::1", 7842), "[fd7a:115c:a1e0::1]:7842")
        self.assertEqual(_format_endpoint("[fd7a:115c:a1e0::1]:7845", 7842), "[fd7a:115c:a1e0::1]:7845")
        self.assertEqual(_format_endpoint("100.64.1.2", 7842), "100.64.1.2:7842")

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            srv = tmp / "srv"
            (srv / "world").mkdir(parents=True)
            (srv / "server.properties").write_text("server-port=25565\n", encoding="utf-8")

            with mock.patch.dict(os.environ, _clean_env(tmp), clear=True):
                os.environ["MC_CLUSTER_STATE_DIR"] = str(tmp / "state")
                os.environ["MC_SKIP_ENSURE_AGENT"] = "1"
                cfg = save_cluster_config({
                    "enabled": True,
                    "cluster_id": "cid-pair-val",
                    "cluster_secret": "s" * 32,
                    "node_id": "node-a",
                    "node_name": "Node A",
                    "server_dir": str(srv),
                    "backups_dir": str(tmp / "bkp"),
                })
                save_ownership({
                    "cluster_id": "cid-pair-val",
                    "owner_id": "node-a",
                    "mc_state": "stopped",
                    "pending_cloud_sync": True,
                    "last_cloud_sync_error": "old error",
                })
                bad_init = argparse.Namespace(
                    my_id="   ", my_name="", my_ip="", peer_id="", peer_name="", peer_ip="",
                    port=7842, coordinator_url=None, append=True, invite=True, reset=False,
                )
                self.assertEqual(cmd_pair_init(cfg, bad_init), 1)

                import base64
                bad_port_tok = base64.urlsafe_b64encode(json.dumps({
                    "v": 2,
                    "cluster_id": "cid-p2",
                    "cluster_secret": "s" * 32,
                    "initial_owner_id": "host-1",
                    "mc_port": 99999,
                    "peer": {"node_id": "host-1", "endpoints": ["127.0.0.1:7842"]},
                }).encode("utf-8")).decode("ascii")
                bad_join = argparse.Namespace(
                    token=bad_port_tok, my_id="", my_name="", my_ip="", smp_root=str(tmp / "joined"), port=0,
                )
                self.assertEqual(cmd_pair_join(cfg, bad_join), 1)

                ok_tok = base64.urlsafe_b64encode(json.dumps({
                    "v": 2,
                    "cluster_id": "cid-p2",
                    "cluster_secret": "s" * 32,
                    "initial_owner_id": "host-1",
                    "mc_port": 25565,
                    "peer": {"node_id": "host-1", "endpoints": ["127.0.0.1:7842"]},
                }).encode("utf-8")).decode("ascii")
                unsafe_root_join = argparse.Namespace(
                    token=ok_tok, my_id="node-b", my_name="Node B", my_ip="", smp_root="/", port=0,
                )
                self.assertEqual(cmd_pair_join(cfg, unsafe_root_join), 1)

                add_v6 = argparse.Namespace(id="peer-v6", name="V6 Peer", ip=["fd7a:115c:a1e0::1"], port=7842)
                self.assertEqual(cmd_peer_add(cfg, add_v6), 0)

                rc_leave = cmd_leave(cfg, force_abandon=True)
                self.assertEqual(rc_leave, 0)
                own_after = load_ownership(cfg)
                self.assertNotIn("pending_cloud_sync", own_after)
                self.assertNotIn("last_cloud_sync_error", own_after)
                self.assertEqual(own_after["transfer_state"], "idle")

    def test_setup_wizard_validates_ram_and_registers_cloud_endpoints(self):
        import base64
        from setup_wizard import run_setup_wizard

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            srv = tmp / "srv"
            srv.mkdir()
            (srv / "world").mkdir()
            (srv / "server.properties").write_text("server-port=25565\n", encoding="utf-8")
            (srv / "server.jar").write_bytes(b"jar")

            with mock.patch.dict(os.environ, _clean_env(tmp), clear=True):
                os.environ["MC_CLUSTER_STATE_DIR"] = str(tmp / "state")
                rc_bad_ram = run_setup_wizard(
                    role="host",
                    cluster_name="ram-test",
                    server_path=str(srv),
                    server_jar="server.jar",
                    min_ram="2G;whoami",
                    max_ram="4G",
                    non_interactive=True,
                )
                self.assertEqual(rc_bad_ram, 1)

                tok = base64.urlsafe_b64encode(json.dumps({
                    "v": 2,
                    "cluster_id": "wiz-cloud",
                    "cluster_secret": "s" * 32,
                    "cloud_coordinator_url": "https://worker.example",
                    "cloud_storage_type": "s3",
                    "cloud_s3_endpoint": "https://s3.example",
                    "cloud_s3_bucket": "bkt",
                    "cloud_s3_access_key": "AK",
                    "cloud_s3_secret_key": "SK",
                    "initial_owner_id": "host-1",
                    "peer": {"node_id": "host-1", "endpoints": ["100.64.0.10:7842"]},
                }).encode("utf-8")).decode("ascii")

                with mock.patch("setup_wizard.collect_tailscale_info", return_value={"ipv4": "100.64.0.22"}), \
                     mock.patch("setup_wizard.register_cloud_peer", return_value=(True, "OK", {})) as m_reg, \
                     mock.patch("utils.cli_pairing.announce_self_to_peers", return_value=[]):
                    rc_join = run_setup_wizard(
                        role="join",
                        invite_token=f"MCHOST-PAIR-v1:{tok}",
                        node_id="wiz-peer",
                        node_name="Wiz Peer",
                        server_path=str(tmp / "wiz-srv"),
                        non_interactive=True,
                    )
                self.assertEqual(rc_join, 0)
                m_reg.assert_called_once()
                self.assertIn("100.64.0.22:7842", m_reg.call_args.kwargs.get("endpoints") or [])

    def test_sync_apply_mixed_case_rename_and_new_download_keeps_target_dir_casing(self):
        from utils.sync_manifest import apply_staged_sync, build_manifest, compute_sync_plan, staging_dir_for, write_staged_file_from_stream

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            src = tmp / "src"
            dst = tmp / "dst"
            (src / "config").mkdir(parents=True)
            (src / "config" / "old.cfg").write_bytes(b"same-content")
            (src / "config" / "new.cfg").write_bytes(b"new-content")

            (dst / "Config").mkdir(parents=True)
            (dst / "Config" / "old.cfg").write_bytes(b"same-content")

            manifest = build_manifest(src)
            # Simulate case-insensitive samefile behavior (NTFS) even on case-sensitive Linux tmpfs
            orig_samefile = os.path.samefile

            def fake_samefile(a, b):
                try:
                    return orig_samefile(a, b)
                except OSError:
                    return Path(a).as_posix().lower() == Path(b).as_posix().lower()

            with mock.patch("utils.sync_manifest.os.path.samefile", side_effect=fake_samefile):
                plan = compute_sync_plan(manifest, dst)

            stage_root = staging_dir_for(dst, "tid-case-mix")
            for item in plan["to_download"]:
                data = (src / item["path"]).read_bytes()
                write_staged_file_from_stream(stage_root, item["path"], item["size"], item["sha256"], [data])

            ok, msg = apply_staged_sync(dst, "tid-case-mix", manifest, plan)
            self.assertTrue(ok, msg)
            self.assertTrue((dst / "config" / "old.cfg").is_file())
            self.assertTrue((dst / "config" / "new.cfg").is_file())
            top_names = sorted(p.name for p in dst.iterdir() if not p.name.startswith("."))
            self.assertEqual(top_names, ["config"])

    def test_providers_dns_label_guard_and_tui_csi_drain_and_worker_ttl_nan(self):
        import shutil
        import subprocess
        from utils.process_guard import _cmdline_matches_jar, _matches_other_profile
        from utils.providers_win import _query_minecraft_srv_record
        from utils.tui import read_key

        # 1. Overlong DNS label rejected cleanly instead of crashing struct/bytes
        self.assertEqual(_query_minecraft_srv_record("a" * 70 + ".example.com"), (None, ""))

        # 2. Boundary JAR & other-profile cmdline matching
        self.assertFalse(_cmdline_matches_jar("java -jar my-server.jar.bak", "server.jar"))
        self.assertTrue(_cmdline_matches_jar("java -Xmx4G -jar server.jar nogui", "server.jar"))
        self.assertTrue(_matches_other_profile("java -jar /srv/alpha/server.jar", ["/srv/alpha"]))

        # 3. TUI read_key drains Delete (\x1b[3~) completely without leaking '~'
        if os.name != "nt":
            r_fd, w_fd = os.pipe()
            try:
                os.write(w_fd, b"\x1b[3~Q")
                os.close(w_fd)
                w_fd = -1
                with mock.patch("utils.tui.sys.stdin") as m_stdin:
                    m_stdin.fileno.return_value = r_fd
                    k1 = read_key(timeout=0.2)
                    k2 = read_key(timeout=0.2)
                self.assertEqual(k1, "")
                self.assertEqual(k2, "Q")
            finally:
                os.close(r_fd)
                if w_fd != -1:
                    os.close(w_fd)

        # 4. Cloudflare worker reserve rejects NaN ttl_s into default 1200s instead of null expiry
        node = shutil.which("node")
        if node:
            js = r"""
import { readFileSync } from "node:fs";
const src = readFileSync("cloudflare_worker/worker.js", "utf8");
const patched = src.replace(/^import\s+.*from\s+["']cloudflare:workers["'];\s*$/m, "class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }");
const modUrl = "data:text/javascript;base64," + Buffer.from(patched, "utf8").toString("base64");
const { ClusterLockDO } = await import(modUrl);
let saved = null;
const fakeCtx = {
  blockConcurrencyWhile: (fn) => fn(),
  storage: {
    sql: {
      exec: (sql, ...args) => {
        if (sql.startsWith("SELECT payload")) return { toArray: () => saved ? [{ payload: saved }] : [] };
        if (sql.startsWith("INSERT OR REPLACE INTO cluster_state")) saved = args[0];
        return { toArray: () => [] };
      }
    }
  }
};
const doObj = new ClusterLockDO(fakeCtx, {});
const req = new Request("https://do.internal/c1/reserve", {
  method: "POST",
  body: JSON.stringify({ requester_id: "n1", phase: "pushing", ttl_s: "not-a-number" }),
});
const resp = await doObj.fetch(req);
const out = await resp.json();
if (!out.ok || typeof out.state.pending_start.expires_at_ms !== "number" || !Number.isFinite(out.state.pending_start.expires_at_ms)) {
  console.error("BAD:", out);
  process.exit(1);
}
console.log("OK");
"""
            res = subprocess.run([node, "--input-type=module", "-e", js], cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)


class Batch3ServerControllerAndAgentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pmw_b3_sc_"))
        self.orig_env = os.environ.copy()
        os.environ["HOME"] = str(self.tmp / "home")
        os.environ["XDG_STATE_HOME"] = str(self.tmp / "state")
        os.environ["MC_BASE_STATE_DIR"] = str(self.tmp / "state" / "mc-host-manager")
        os.environ["MC_CLUSTER_STATE_DIR"] = str(self.tmp / "state" / "mc-host-manager" / "profiles" / "default")
        self.srv = self.tmp / "server"
        self.srv.mkdir(parents=True)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.orig_env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_get_logs_zero_negative_and_player_tracking(self):
        from utils.server_controller import ServerController

        sc = ServerController()
        with sc.log_lock:
            sc.logs.extend(["line1", "line2", "line3"])
        self.assertEqual(sc.get_logs(0), [])
        self.assertEqual(sc.get_logs(-3), [])
        self.assertEqual(sc.get_logs(2), ["line2", "line3"])
        self.assertEqual(sc.get_logs("bad-int"), ["line1", "line2", "line3"])

        sc._update_player_tracking("[12:00:00] [Server thread/INFO]: Steve joined the game")
        sc._update_player_tracking("[12:00:01] [Server thread/INFO]: Alex has the following entity data: {Health:18.5f, foodLevel:19, playerGameType:2}")
        self.assertIn("Steve", sc.online_players)
        self.assertEqual(sc.player_stats["Alex"]["health"], 18.5)
        self.assertEqual(sc.player_stats["Alex"]["hunger"], 19)
        self.assertEqual(sc.player_stats["Alex"]["gamemode"], "adventure")

        sc._update_player_tracking("[12:00:02] [Server thread/INFO]: There are 1 of a max of 20 players online: Alex")
        self.assertEqual(sc.online_players, {"Alex"})
        sc._update_player_tracking("[12:00:03] [Server thread/INFO]: Alex left the game")
        self.assertEqual(sc.online_players, set())

    def test_prepare_for_copy_and_get_ram_mb_on_linux(self):
        from utils.server_controller import ServerController

        sc = ServerController()
        self.assertFalse(sc.prepare_for_copy())

        fake_proc = mock.MagicMock()
        fake_proc.pid = os.getpid()
        fake_proc.poll.return_value = None
        sc.proc = fake_proc
        sc.ready = True
        sent = []
        sc.send_command = lambda cmd: sent.append(cmd) or True

        with mock.patch("utils.server_controller.time.sleep", lambda _s: None):
            self.assertTrue(sc.prepare_for_copy())
        sc.resume_saves()
        self.assertEqual(sent, ["save-off", "save-all", "save-on"])

        if Path(f"/proc/{os.getpid()}/status").exists():
            ram = sc.get_ram_mb()
            self.assertGreater(ram, 0.0)

    def test_agent_handler_loopback_shutdown_and_console_logs_bad_n(self):
        import mc_agent
        from utils.cluster_state import LOCAL_TOKEN_HEADER, get_or_create_local_token, load_cluster_config, save_cluster_config

        cfg = load_cluster_config()
        cfg["server_dir"] = str(self.srv)
        cfg["backups_dir"] = str(self.tmp / "backups")
        cfg["allow_console"] = True
        save_cluster_config(cfg)
        token = get_or_create_local_token()

        def make_handler(method: str, path: str, client_ip: str = "127.0.0.1", headers: dict | None = None):
            h = object.__new__(mc_agent.AgentHandler)
            h.client_address = (client_ip, 55555)
            h.path = path
            h.command = method
            h.headers = dict(headers or {})
            h.rfile = io.BytesIO(b"")
            h.wfile = io.BytesIO()
            h._status = None
            h.send_response = lambda code: setattr(h, "_status", code)
            h.send_header = lambda _k, _v: None
            h.end_headers = lambda: None
            return h

        orig_mc_server = mc_agent.mc_agent_server
        try:
            # Non-loopback client blocked even with valid Host & token
            h_ext = make_handler("GET", "/v1/local/status", client_ip="10.0.0.5", headers={"Host": "127.0.0.1:7842", LOCAL_TOKEN_HEADER: token})
            h_ext.do_GET()
            self.assertEqual(h_ext._status, 403)

            # DNS-rebinding non-loopback Host header blocked even from 127.0.0.1
            h_dns = make_handler("GET", "/v1/local/status", client_ip="127.0.0.1", headers={"Host": "evil.example:7842", LOCAL_TOKEN_HEADER: token})
            h_dns.do_GET()
            self.assertEqual(h_dns._status, 403)

            # Invalid n in /v1/local/console/logs?n=bad does not crash
            mc_agent.mc_agent_server = mock.MagicMock()
            mc_agent.mc_agent_server.is_running.return_value = True
            mc_agent.mc_agent_server.is_ready.return_value = True
            mc_agent.mc_agent_server.get_logs.return_value = ["ok-line"]

            h_logs = make_handler("GET", "/v1/local/console/logs?n=notanumber", headers={"Host": "127.0.0.1:7842", LOCAL_TOKEN_HEADER: token})
            h_logs.do_GET()
            self.assertEqual(h_logs._status, 200)
            mc_agent.mc_agent_server.get_logs.assert_called_with(120)

            # agent-shutdown refused with 409 when MC is running, allowed with 200 when stopped
            h_sd_busy = make_handler("POST", "/v1/local/agent-shutdown", headers={"Host": "127.0.0.1:7842", LOCAL_TOKEN_HEADER: token, "Content-Length": "0"})
            h_sd_busy.server = mock.MagicMock()
            h_sd_busy.do_POST()
            self.assertEqual(h_sd_busy._status, 409)

            mc_agent.mc_agent_server.is_running.return_value = False
            h_sd_ok = make_handler("POST", "/v1/local/agent-shutdown", headers={"Host": "127.0.0.1:7842", LOCAL_TOKEN_HEADER: token, "Content-Length": "0"})
            h_sd_ok.server = mock.MagicMock()
            with mock.patch("threading.Thread") as m_thr:
                h_sd_ok.do_POST()
            self.assertEqual(h_sd_ok._status, 200)
            m_thr.assert_called_once()
        finally:
            mc_agent.mc_agent_server = orig_mc_server


class Batch3CloudAndHandoverResilienceTests(unittest.TestCase):
    def test_blob_url_encodes_special_chars_and_preserves_sas_query(self):
        from utils.cloud_sync import _blob_url

        u = _blob_url("https://acct.blob.core.windows.net/cont?sv=2023&sig=abc%2B1", "clusters/my smp#1/objects/abc.bin")
        self.assertIn("/cont/clusters/my%20smp%231/objects/abc.bin", u)
        self.assertTrue(u.endswith("?sv=2023&sig=abc%2B1"))

    def test_s3_list_objects_invalid_xml_and_multipart_part_retry(self):
        from utils import s3_client

        cfg = {
            "cloud_s3_endpoint": "https://s3.example.test",
            "cloud_s3_bucket": "my-bucket",
            "cloud_s3_access_key": "ak",
            "cloud_s3_secret_key": "sk",
            "cloud_s3_region": "us-east-1",
        }
        sess = mock.MagicMock()
        bad_xml_resp = mock.MagicMock(status_code=200, content=b"<truncated>", text="<truncated>")
        sess.get.return_value = bad_xml_resp
        with self.assertRaises(RuntimeError) as ctx:
            s3_client.list_objects(sess, cfg, prefix="objects/")
        self.assertIn("invalid XML", str(ctx.exception))

        # Multipart retry on transient network error + 503 before 200 ETag
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "big.bin"
            fp.write_bytes(b"A" * 64)
            init_xml = b"<InitiateMultipartUploadResult><UploadId>up-1</UploadId></InitiateMultipartUploadResult>"
            comp_xml = b"<CompleteMultipartUploadResult></CompleteMultipartUploadResult>"
            sess.post.side_effect = [
                mock.MagicMock(status_code=200, content=init_xml, text=""),
                mock.MagicMock(status_code=200, content=comp_xml, text=""),
            ]
            sess.put.side_effect = [
                OSError("transient socket drop"),
                mock.MagicMock(status_code=503, headers={}, text="slow down"),
                mock.MagicMock(status_code=200, headers={"ETag": '"etag-1"'}, text=""),
            ]
            with mock.patch.object(s3_client, "BLOCK_THRESHOLD_BYTES", 8), mock.patch.object(s3_client, "BLOCK_CHUNK_BYTES", 64), mock.patch("utils.s3_client.time.sleep", lambda _s: None):
                s3_client.upload_file(sess, cfg, "objects/test.bin", fp, 64)
            self.assertEqual(sess.put.call_count, 3)

    def test_handover_atomic_write_text_cleans_up_on_failure(self):
        from utils.handover import _atomic_write_text

        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / ".mc-last-manifest.json"
            _atomic_write_text(target, '{"ok":1}')
            self.assertEqual(target.read_text(encoding="utf-8"), '{"ok":1}')
            self.assertEqual(list(Path(td).glob("*.tmp.*")), [])

            with mock.patch("utils.handover.os.replace", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    _atomic_write_text(target, '{"ok":2}')
            self.assertEqual(target.read_text(encoding="utf-8"), '{"ok":1}')
            self.assertEqual(list(Path(td).glob("*.tmp.*")), [])


if __name__ == "__main__":
    unittest.main()
