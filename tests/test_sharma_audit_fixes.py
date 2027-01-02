from __future__ import annotations

import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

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
    env["PYTHONPATH"] = str(REPO_ROOT)
    for k in ("MC_BASE_STATE_DIR", "MC_CLUSTER_STATE_DIR", "MC_SERVER_PROFILE", "MC_AGENT_PINNED_PROFILE"):
        env.pop(k, None)
    return env


def _base_state_dir(env: dict[str, str]) -> Path:
    root = Path(env["LOCALAPPDATA"]) if os.name == "nt" else Path(env["XDG_STATE_HOME"])
    return root / "mc-host-manager"


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class SharmaAuditFixesTests(unittest.TestCase):
    def test_multi_profile_agent_preserves_base_dir_and_detects_other_playit_profile(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            env = _clean_env(tmp)
            base = _base_state_dir(env)
            (base / "profiles" / "alpha").mkdir(parents=True)
            (base / "profiles" / "beta").mkdir(parents=True)
            (base / "active_profile.txt").write_text("beta\n", encoding="utf-8")

            p_alpha = _free_tcp_port()
            p_beta = _free_tcp_port()
            for slug, aport, mc_p in (("alpha", p_alpha, 25565), ("beta", p_beta, 25566)):
                sdir = tmp / slug / "server"
                bdir = tmp / slug / "backups"
                sdir.mkdir(parents=True)
                bdir.mkdir(parents=True)
                (base / "profiles" / slug / "cluster_config.json").write_text(json.dumps({
                    "enabled": True,
                    "cluster_id": f"{slug}-smp",
                    "profile_name": slug,
                    "node_id": f"host-{slug}",
                    "node_name": f"Host {slug}",
                    "smp_root": str(tmp / slug),
                    "server_dir": str(sdir),
                    "backups_dir": str(bdir),
                    "mc_port": mc_p,
                    "voicechat_port": 24454,
                    "agent_port": aport,
                    "cluster_secret": "s" * 32,
                    "peers": {},
                    "providers": {},
                }), encoding="utf-8")

            (base / "profiles" / "beta" / "cluster_ownership.json").write_text(json.dumps({
                "cluster_id": "beta-smp",
                "mc_state": "paused",
                "active_providers": ["playit", "tailscale"],
            }), encoding="utf-8")

            ag_env = env.copy()
            ag_env["MC_CLUSTER_STATE_DIR"] = str((base / "profiles" / "alpha").resolve())
            ag_env["MC_AGENT_PORT"] = str(p_alpha)
            proc = subprocess.Popen(
                [sys.executable, str(REPO_ROOT / "mc_agent.py")],
                cwd=str(REPO_ROOT),
                env=ag_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            try:
                ping_data = None
                for _ in range(40):
                    try:
                        with urllib.request.urlopen(f"http://127.0.0.1:{p_alpha}/v1/cluster/ping", timeout=1.0) as r:
                            ping_data = json.loads(r.read().decode("utf-8"))
                            break
                    except Exception:
                        import time
                        time.sleep(0.1)
                self.assertIsNotNone(ping_data)
                self.assertEqual(ping_data["cluster_id"], "alpha-smp")
                self.assertEqual(Path(ping_data["state_dir"]).resolve(), (base / "profiles" / "alpha").resolve())
            finally:
                proc.terminate()
                proc.communicate(timeout=5)

            # Verify inside an agent-pinned process that list_server_profiles() & other_profiles_using_playit() see beta!
            probe = (
                "import os\n"
                "from pathlib import Path\n"
                "os.environ['MC_BASE_STATE_DIR'] = os.environ['PROBE_BASE']\n"
                "os.environ['MC_AGENT_PINNED_PROFILE'] = 'alpha'\n"
                "os.environ.pop('MC_CLUSTER_STATE_DIR', None)\n"
                "from utils.cluster_state import list_server_profiles, get_cluster_state_dir\n"
                "from utils.providers_win import other_profiles_using_playit\n"
                "assert Path(get_cluster_state_dir()).name == 'alpha'\n"
                "profs = [p['profile'] for p in list_server_profiles()]\n"
                "assert 'alpha' in profs and 'beta' in profs, profs\n"
                "assert other_profiles_using_playit() is True\n"
                "print('OK')\n"
            )
            r = subprocess.run(
                [sys.executable, "-c", probe],
                env={**env, "PROBE_BASE": str(base.resolve())},
                capture_output=True,
                text=True,
            )
            self.assertEqual(r.returncode, 0, msg=r.stderr or r.stdout)
            self.assertEqual(r.stdout.strip(), "OK")

    def test_offline_auto_sync_recovers_after_pause_expiry_offline(self):
        import time
        from utils.cluster_api import OfflineAutoSyncWatcher
        from utils.cluster_state import load_ownership, save_cluster_config, save_ownership
        from utils.sync_manifest import build_manifest, manifest_stat_cache_path, save_manifest_cache

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            state_dir = tmp / "state"
            srv = tmp / "srv"
            srv.mkdir(parents=True)
            (srv / "world").mkdir()
            (srv / "world" / "level.dat").write_bytes(b"world-bytes-1")
            (srv / "server.properties").write_text("server-port=25565\n", encoding="utf-8")

            env_patch = {
                "HOME": str(tmp / "home"),
                "MC_CLUSTER_STATE_DIR": str(state_dir),
            }
            with mock.patch.dict(os.environ, env_patch):
                os.environ.pop("MC_BASE_STATE_DIR", None)
                os.environ.pop("MC_SERVER_PROFILE", None)
                cfg = save_cluster_config({
                    "enabled": True,
                    "cluster_id": "c-pause-recover",
                    "cluster_secret": "s" * 32,
                    "node_id": "node-a",
                    "node_name": "Node A",
                    "server_dir": str(srv),
                    "backups_dir": str(tmp / "backups"),
                    "cloud_coordinator_url": "https://worker.example",
                    "cloud_storage_type": "s3",
                    "cloud_s3_endpoint": "https://s3.example",
                    "cloud_s3_bucket": "bkt",
                    "cloud_s3_access_key": "ak",
                    "cloud_s3_secret_key": "sk",
                })
                m = build_manifest(srv)
                save_manifest_cache(manifest_stat_cache_path(cfg), m)
                save_ownership({
                    "cluster_id": "c-pause-recover",
                    "epoch": 2,
                    "owner_id": "node-a",
                    "owner_name": "Node A",
                    "mc_state": "paused",
                    "paused_force": False,
                    "paused_until_epoch": time.time() - 5,
                    "last_manifest_sha256": m["manifest_sha256"],
                })

                class FakeMC:
                    def is_running(self):
                        return False

                watcher = OfflineAutoSyncWatcher(FakeMC())
                with mock.patch("utils.cloud_sync.mark_cloud_stopped", return_value=(False, "HTTP 0 timeout", {})):
                    self.assertEqual(watcher.step(), "pause_expired")

                own1 = load_ownership(cfg)
                self.assertEqual(own1["mc_state"], "stopped")
                self.assertTrue(own1.get("pending_cloud_sync"))
                self.assertIn("mark-stopped failed", own1.get("last_cloud_sync_error", ""))

                # Now Cloud returns online (still mc_state="running", sync_state="dirty") with NO local file edits
                c_running = {
                    "owner_id": "node-a",
                    "mc_state": "running",
                    "sync_state": "dirty",
                    "epoch": 2,
                    "manifest_sha256": m["manifest_sha256"],
                }
                c_stopped = {
                    "owner_id": "node-a",
                    "mc_state": "stopped",
                    "sync_state": "dirty",
                    "epoch": 2,
                    "manifest_sha256": m["manifest_sha256"],
                }
                c_synced = {
                    "owner_id": "node-a",
                    "mc_state": "stopped",
                    "sync_state": "synced",
                    "epoch": 3,
                    "manifest_sha256": m["manifest_sha256"],
                }
                with mock.patch("utils.cloud_sync.fetch_cloud_state", return_value=(True, "ok", c_running)), \
                     mock.patch("utils.cloud_sync.mark_cloud_stopped", return_value=(True, "ok", c_stopped)) as m_stop, \
                     mock.patch("utils.cloud_sync.push_server_to_cloud", return_value=(True, "Synced", c_synced)) as m_push:
                    self.assertEqual(watcher.step(), "synced")
                self.assertEqual(m_stop.call_count, 1)
                self.assertEqual(m_push.call_count, 1)

                own2 = load_ownership(cfg)
                self.assertFalse(own2.get("pending_cloud_sync"))
                self.assertNotIn("last_cloud_sync_error", own2)
                self.assertEqual(own2["epoch"], 3)

    def test_cmd_post_stop_marks_pending_cloud_sync_on_offline_failure(self):
        from utils import cli_cluster
        from utils.cluster_state import load_ownership, save_cluster_config, save_ownership

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            srv = tmp / "srv"
            srv.mkdir()
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(tmp / "state")}):
                os.environ.pop("MC_BASE_STATE_DIR", None)
                cfg = save_cluster_config({
                    "enabled": True,
                    "cluster_id": "c-stop-fail",
                    "cluster_secret": "s" * 32,
                    "node_id": "node-a",
                    "node_name": "Node A",
                    "server_dir": str(srv),
                    "backups_dir": str(tmp / "bkp"),
                    "cloud_coordinator_url": "https://worker.example",
                    "cloud_storage_type": "s3",
                    "cloud_s3_endpoint": "https://s3.example",
                    "cloud_s3_bucket": "bkt",
                    "cloud_s3_access_key": "ak",
                    "cloud_s3_secret_key": "sk",
                })
                save_ownership({
                    "cluster_id": "c-stop-fail",
                    "epoch": 2,
                    "owner_id": "node-a",
                    "owner_name": "Node A",
                    "mc_state": "running",
                })
                with mock.patch("mc_cli.inspect_minecraft_runtime", return_value={"running": False}), \
                     mock.patch("mc_cli.mark_cloud_stopped", return_value=(False, "HTTP 0 offline", {})), \
                     mock.patch("mc_cli._set_local_operation"), \
                     mock.patch("sys.stderr", io.StringIO()):
                    rc = cli_cluster.cmd_post_stop(cfg)
                self.assertEqual(rc, 1)
                own = load_ownership(cfg)
                self.assertTrue(own.get("pending_cloud_sync"))
                self.assertIn("mark-stopped failed", own.get("last_cloud_sync_error", ""))

    def test_advanced_menu_peer_add_cancels_cleanly_without_ip(self):
        from utils import cli_lifecycle

        cfg = {"cluster_id": "smp", "server_dir": "/tmp/s"}
        menu_choices = iter(["invite", "manual", None])
        prompts = iter(["friend-2", "Friend Two", ""])
        out = io.StringIO()
        with mock.patch("mc_cli.load_cluster_config", return_value=cfg), \
             mock.patch("mc_cli.prompt_menu_tui", side_effect=lambda *a, **kw: next(menu_choices)), \
             mock.patch.object(cli_lifecycle, "_menu_prompt_line", side_effect=lambda _lbl: next(prompts)), \
             mock.patch("mc_cli.sys.stdin.isatty", return_value=True), \
             mock.patch("mc_cli.main") as m_main, \
             mock.patch.object(cli_lifecycle, "_pause_before_menu"), \
             mock.patch("sys.stdout", out):
            rc = cli_lifecycle._menu_run_advanced(cfg, nav_state={})
        self.assertIsNone(rc)
        m_main.assert_not_called()
        self.assertIn("peer IP/endpoint is required", out.getvalue())

    def test_cmd_servers_displays_paused_state(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            env = _clean_env(tmp)
            base = _base_state_dir(env)
            (base / "profiles" / "alpha").mkdir(parents=True)
            (base / "active_profile.txt").write_text("alpha\n", encoding="utf-8")
            (base / "profiles" / "alpha" / "cluster_config.json").write_text(json.dumps({
                "enabled": True,
                "cluster_id": "alpha-smp",
                "profile_name": "alpha",
                "server_dir": str(tmp / "srv"),
                "backups_dir": str(tmp / "bkp"),
                "mc_port": 25565,
                "agent_port": _free_tcp_port(),
            }), encoding="utf-8")
            (base / "profiles" / "alpha" / "cluster_ownership.json").write_text(json.dumps({
                "cluster_id": "alpha-smp",
                "mc_state": "paused",
            }), encoding="utf-8")
            r = subprocess.run([sys.executable, str(REPO_ROOT / "mc_cli.py"), "servers"], env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, msg=r.stderr)
            self.assertIn("mc=Paused", r.stdout)

    def test_updater_checks_setup_wizard_and_resolves_profile_port(self):
        if os.name != "nt":
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                staged = tmp / "repo"
                shutil.copytree(REPO_ROOT, staged, ignore=shutil.ignore_patterns(".git", "__pycache__", "tests"))
                with open(staged / "setup_wizard.py", "a", encoding="utf-8") as fh:
                    fh.write("\ndef broken(:\n    pass\n")
                r_syn = subprocess.run(
                    [
                        "bash",
                        "-c",
                        f'source <(sed -n "/^verify_staged_python()/,/^}}/p" "{REPO_ROOT}/update.sh"); verify_staged_python "{staged}"',
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(r_syn.returncode, 0)

                state_b = tmp / "state_b"
                (state_b / "profiles" / "custom1").mkdir(parents=True)
                (state_b / "profiles" / "custom1" / "cluster_config.json").write_text(json.dumps({"agent_port": 7855}), encoding="utf-8")
                r_port = subprocess.run(
                    [
                        "bash",
                        "-c",
                        f'STATE_BASE="{state_b}"; source <(sed -n "/^resolve_active_agent_port()/,/^}}/p" "{REPO_ROOT}/update.sh"); resolve_active_agent_port',
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(r_port.returncode, 0)
                self.assertEqual(r_port.stdout.strip(), "7855")

        # Structural check for Windows parity (not runnable on Linux)
        upd_bat = (REPO_ROOT / "update.bat").read_bytes()
        self.assertIn(b"\r\n", upd_bat)
        self.assertIn(b"'setup_wizard.py'", upd_bat)

        ps1 = (REPO_ROOT / "windows" / "mcserver.ps1").read_bytes()
        self.assertIn(b"\r\n", ps1)
        self.assertIn(b"$quotedTail", ps1)

    def test_resume_failed_cloud_start_rollback_preserves_paused_state(self):
        from utils import cli_lifecycle
        from utils.cluster_state import load_ownership, save_cluster_config, save_ownership

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            srv = tmp / "srv"
            srv.mkdir()
            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(tmp / "state")}):
                os.environ.pop("MC_BASE_STATE_DIR", None)
                cfg = save_cluster_config({
                    "enabled": True,
                    "cluster_id": "c-res-rb",
                    "cluster_secret": "s" * 32,
                    "node_id": "node-a",
                    "node_name": "Node A",
                    "server_dir": str(srv),
                    "backups_dir": str(tmp / "bkp"),
                    "cloud_coordinator_url": "https://worker.example",
                    "cloud_storage_type": "s3",
                    "cloud_s3_endpoint": "https://s3.example",
                    "cloud_s3_bucket": "bkt",
                    "cloud_s3_access_key": "ak",
                    "cloud_s3_secret_key": "sk",
                })
                save_ownership({
                    "cluster_id": "c-res-rb",
                    "epoch": 3,
                    "owner_id": "node-a",
                    "owner_name": "Node A",
                    "mc_state": "paused",
                    "paused_providers": ["playit", "tailscale"],
                    "paused_mode": "crossplay",
                })
                status_payload = {
                    "ok": True,
                    "runtime": {"running": False},
                    "managed_running": False,
                    "ownership": load_ownership(cfg),
                }
                with mock.patch("mc_cli.ensure_local_agent", return_value=(True, "ok")), \
                     mock.patch("mc_cli._local_get", return_value=(200, status_payload)), \
                     mock.patch("mc_cli._set_local_operation"), \
                     mock.patch("mc_cli.cmd_pre_resume", return_value=(0, {"acquired_cloud": True})), \
                     mock.patch.object(cli_lifecycle, "_ensure_systemd_playit_started"), \
                     mock.patch.object(cli_lifecycle, "_execute_local_start", return_value=(False, {"msg": "boom"})), \
                     mock.patch("mc_cli.abort_cloud_start", return_value=(True, "ok", {"epoch": 4, "owner_id": "node-a", "owner_name": "Node A", "manifest_sha256": "abc"})), \
                     mock.patch("mc_cli.release_cloud_reservation"):
                    rc = cli_lifecycle.cmd_win_resume(cfg, [])
                self.assertEqual(rc, 1)
                own = load_ownership(cfg)
                self.assertEqual(own["mc_state"], "paused")
                self.assertEqual(own["epoch"], 4)

    def test_set_path_refuses_when_server_is_paused(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            env = _clean_env(tmp)
            state_dir = tmp / "state"
            srv1 = tmp / "srv1"
            srv2 = tmp / "srv2"
            srv1.mkdir()
            srv2.mkdir()
            (srv1 / "server.properties").write_text("server-port=25565\n", encoding="utf-8")
            (srv2 / "server.properties").write_text("server-port=25565\n", encoding="utf-8")
            env["MC_CLUSTER_STATE_DIR"] = str(state_dir)
            (state_dir).mkdir(parents=True, exist_ok=True)
            (state_dir / "cluster_config.json").write_text(json.dumps({
                "enabled": True,
                "cluster_id": "p-test",
                "node_id": "node-a",
                "node_name": "Node A",
                "server_dir": str(srv1),
                "backups_dir": str(tmp / "bkp"),
                "mc_port": 25565,
                "agent_port": _free_tcp_port(),
            }), encoding="utf-8")
            (state_dir / "cluster_ownership.json").write_text(json.dumps({
                "cluster_id": "p-test",
                "mc_state": "paused",
            }), encoding="utf-8")
            r = subprocess.run(
                [sys.executable, str(REPO_ROOT / "mc_cli.py"), "set-path", str(srv2), "--yes"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r.returncode, 1)
            self.assertIn("PAUSED", r.stderr)

    def test_pid_alive_ignores_linux_zombie_state(self):
        from utils import process_guard

        with tempfile.TemporaryDirectory() as td:
            fake_stat = Path(td) / "stat"
            fake_stat.write_text("99999 (java (mc)) Z 1 99999 99999 0 -1\n", encoding="utf-8")

            orig_path = process_guard.Path

            def fake_path(p):
                if str(p) == "/proc/99999/stat":
                    return fake_stat
                return orig_path(p)

            with mock.patch("utils.process_guard.platform.system", return_value="Linux"), \
                 mock.patch("utils.process_guard.os.kill", return_value=None), \
                 mock.patch("utils.process_guard.Path", side_effect=fake_path):
                self.assertFalse(process_guard.pid_alive(99999))
                fake_stat.write_text("99999 (java (mc)) S 1 99999 99999 0 -1\n", encoding="utf-8")
                self.assertTrue(process_guard.pid_alive(99999))

    def test_cloud_pull_retries_transient_503_and_caches_uptodate_fast_path(self):
        import hashlib
        from utils import cloud_sync
        from utils.cluster_state import save_cluster_config
        from utils.sync_manifest import build_manifest, load_manifest_cache, manifest_stat_cache_path

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            srv = tmp / "srv"
            srv.mkdir()
            (srv / "world").mkdir()
            payload = b"region-bytes-123"
            (srv / "world" / "level.dat").write_bytes(payload)
            (srv / "server.properties").write_text("server-port=25565\n", encoding="utf-8")

            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(tmp / "state")}):
                os.environ.pop("MC_BASE_STATE_DIR", None)
                cfg = save_cluster_config({
                    "enabled": True,
                    "cluster_id": "c-retry",
                    "cluster_secret": "s" * 32,
                    "node_id": "node-b",
                    "node_name": "Node B",
                    "server_dir": str(srv),
                    "backups_dir": str(tmp / "bkp"),
                    "cloud_coordinator_url": "https://worker.example",
                    "cloud_storage_type": "azure",
                    "cloud_blob_sas_url": "https://acct.blob.core.windows.net/cont?sv=1",
                })
                manifest = build_manifest(srv)
                msha = manifest["manifest_sha256"]

                # 1. Fast path when local already matches Cloud manifest still writes stat cache
                fake_manifest_resp = mock.MagicMock(status_code=200)
                fake_manifest_resp.json.return_value = manifest
                fake_sess = mock.MagicMock()
                fake_sess.get.return_value = fake_manifest_resp
                with mock.patch.object(cloud_sync, "_http_session", return_value=fake_sess):
                    ok, _msg = cloud_sync.pull_server_from_cloud(cfg, manifest_sha256=msha)
                self.assertTrue(ok)
                cached = load_manifest_cache(manifest_stat_cache_path(cfg))
                self.assertIsNotNone(cached)
                self.assertEqual(cached.get("manifest_sha256"), msha)

                # 2. Transient 503 on object download retries cleanly and succeeds
                (srv / "world" / "level.dat").write_bytes(b"stale-local-bytes")
                cache_p = manifest_stat_cache_path(cfg)
                if cache_p.exists():
                    cache_p.unlink()

                calls = {"obj": 0}

                class _FakeResp:
                    def __init__(self, status_code, body=b"", json_data=None):
                        self.status_code = status_code
                        self._body = body
                        self._json = json_data

                    def json(self):
                        return self._json

                    def iter_content(self, chunk_size=65536):
                        if self._body:
                            yield self._body

                    def __enter__(self):
                        return self

                    def __exit__(self, *args):
                        return False

                def fake_get(url, headers=None, stream=False, timeout=30.0, **kwargs):
                    assert kwargs.get("allow_redirects") is False
                    if "manifests/" in url:
                        return _FakeResp(200, json_data=manifest)
                    calls["obj"] += 1
                    if calls["obj"] == 1:
                        return _FakeResp(503)
                    path_part = url.split("?", 1)[0]
                    if hashlib.sha256(b"server-port=25565\n").hexdigest() in path_part:
                        return _FakeResp(200, body=b"server-port=25565\n")
                    return _FakeResp(200, body=payload)

                fake_sess2 = mock.MagicMock()
                fake_sess2.get.side_effect = fake_get
                with mock.patch.object(cloud_sync, "_http_session", return_value=fake_sess2), \
                     mock.patch.object(cloud_sync.time, "sleep"):
                    ok2, msg2 = cloud_sync.pull_server_from_cloud(cfg, manifest_sha256=msha, backup_mode="off")
                self.assertTrue(ok2, msg2)
                self.assertGreaterEqual(calls["obj"], 2)
                self.assertEqual((srv / "world" / "level.dat").read_bytes(), payload)

    def test_handover_plan_error_aborts_peer_and_cloud_status_redacts_secrets(self):
        from utils import handover
        from utils.cluster_api import handle_cluster_get
        from utils.cluster_state import get_or_create_local_token, save_cluster_config
        from utils.sync_manifest import build_manifest

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            srv = tmp / "srv"
            srv.mkdir()
            (srv / "world").mkdir()
            (srv / "world" / "level.dat").write_bytes(b"w")
            (srv / "server.properties").write_text("server-port=25565\n", encoding="utf-8")

            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(tmp / "state")}):
                os.environ.pop("MC_BASE_STATE_DIR", None)
                cfg = save_cluster_config({
                    "enabled": True,
                    "cluster_id": "c-ho-abort",
                    "cluster_secret": "sec-" + "a" * 32,
                    "node_id": "node-b",
                    "node_name": "Node B",
                    "server_dir": str(srv),
                    "backups_dir": str(tmp / "bkp"),
                    "cloud_coordinator_url": "https://worker.example",
                    "cloud_storage_type": "s3",
                    "cloud_s3_endpoint": "https://s3.example",
                    "cloud_s3_bucket": "bkt",
                    "cloud_s3_access_key": "SUPERSECRET_AK",
                    "cloud_s3_secret_key": "SUPERSECRET_SK",
                    "cloud_blob_sas_url": "https://acct.blob/?sig=SECRET",
                    "duckdns_token": "DUCK_SECRET",
                })
                manifest = build_manifest(srv)
                def _fake_signed_post(_c, _ep, _p, payload, timeout=30.0):
                    sig = handover.sign_handover_manifest_response(
                        _c["cluster_secret"],
                        str(payload.get("nonce") or ""),
                        "tid-bad",
                        1,
                        manifest["manifest_sha256"],
                    )
                    return 200, {"ok": True, "transfer_id": "tid-bad", "epoch": 1, "manifest": manifest, "manifest_hmac": sig}

                with mock.patch("utils.cloud_sync.fetch_cloud_state", return_value=(True, "ok", {"owner_id": "node-a", "epoch": 1, "mc_state": "running"})), \
                     mock.patch("utils.handover.query_peers_parallel", return_value=[]), \
                     mock.patch("utils.handover.query_peer_status", return_value=(True, "ok", {"_endpoint": "100.1.2.3:7842", "ownership": {"owner_id": "node-a", "epoch": 1}})), \
                     mock.patch("utils.handover._signed_post", side_effect=_fake_signed_post), \
                     mock.patch("utils.handover.compute_sync_plan", side_effect=ValueError("incompatible Windows filename")), \
                     mock.patch("utils.handover._abort_peer_handover") as m_abort:
                    ok_h, msg_h, _ = handover.perform_handover_to_me(cfg)
                self.assertFalse(ok_h)
                self.assertIn("incompatible Windows filename", msg_h)
                m_abort.assert_called_once_with(cfg, "100.1.2.3:7842", "tid-bad")

                # Verify /v1/local/status redacts secrets cleanly
                tok = get_or_create_local_token()
                written = io.BytesIO()
                fake_handler = mock.MagicMock()
                fake_handler.client_address = ("127.0.0.1", 55555)
                fake_handler.headers = {"Host": "127.0.0.1:7842", "X-MC-Local-Token": tok}
                fake_handler.wfile = written
                fake_mc = mock.MagicMock()
                fake_mc.is_running.return_value = False
                fake_mc.is_ready.return_value = False
                fake_mc.get_uptime_seconds.return_value = 0
                with mock.patch("utils.providers_win.WindowsProviderManager.status_snapshot", return_value={}):
                    handled = handle_cluster_get(fake_handler, "/v1/local/status", fake_mc)
                self.assertTrue(handled)
                payload = json.loads(written.getvalue().decode("utf-8"))
                cfg_out = payload["config"]
                for k in ("cluster_secret", "cloud_blob_sas_url", "cloud_s3_access_key", "cloud_s3_secret_key", "duckdns_token"):
                    self.assertNotIn(k, cfg_out)

    def test_push_fails_fast_when_azure_listing_errors(self):
        import utils.cloud_sync as cloud_sync
        from utils.cluster_state import save_cluster_config

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            srv = tmp / "srv"
            srv.mkdir()
            (srv / "world").mkdir()
            (srv / "world" / "level.dat").write_bytes(b"world-data")
            (srv / "server.properties").write_text("server-port=25565\n", encoding="utf-8")
            (srv / "server.jar").write_bytes(b"jar-bytes")

            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(tmp / "state")}):
                os.environ.pop("MC_BASE_STATE_DIR", None)
                cfg = save_cluster_config({
                    "enabled": True,
                    "cluster_id": "c-azure-list-err",
                    "cluster_secret": "sec-" + "a" * 32,
                    "node_id": "node-a",
                    "node_name": "Node A",
                    "server_dir": str(srv),
                    "backups_dir": str(tmp / "bkp"),
                    "server_jar": "server.jar",
                    "cloud_coordinator_url": "https://worker.example",
                    "cloud_storage_type": "azure",
                    "cloud_blob_sas_url": "https://acct.blob.core.windows.net/c?sig=FAKE",
                })
                fake_resp = mock.MagicMock()
                fake_resp.status_code = 403
                fake_resp.text = "AuthorizationPermissionMismatch"
                fake_sess = mock.MagicMock()
                fake_sess.get.return_value = fake_resp

                with mock.patch("utils.cloud_sync._http_session", return_value=fake_sess), \
                     mock.patch("utils.cloud_sync.reserve_cloud_start", return_value=(True, "ok", {"lease_id": "l-1"})), \
                     mock.patch("utils.cloud_sync.release_cloud_reservation"), \
                     mock.patch("utils.cloud_sync.time.sleep"):
                    ok, msg, _ = cloud_sync.push_server_to_cloud(cfg)

                self.assertFalse(ok)
                self.assertIn("Failed to list existing Cloud objects before push", msg)
                self.assertFalse(fake_sess.put.called)

    def test_s3_client_retries_transient_503_on_list_and_upload_bytes(self):
        import utils.s3_client as s3_client

        cfg = {
            "cloud_s3_endpoint": "https://s3.example",
            "cloud_s3_bucket": "bkt",
            "cloud_s3_region": "us-east-1",
            "cloud_s3_access_key": "AK",
            "cloud_s3_secret_key": "SK",
        }
        r_503 = mock.MagicMock()
        r_503.status_code = 503
        r_503.text = "SlowDown"
        r_list_ok = mock.MagicMock()
        r_list_ok.status_code = 200
        r_list_ok.content = (
            b"<ListBucketResult><IsTruncated>false</IsTruncated>"
            b"<Contents><Key>objects/abc</Key><Size>3</Size></Contents></ListBucketResult>"
        )
        r_put_ok = mock.MagicMock()
        r_put_ok.status_code = 200

        fake_sess = mock.MagicMock()
        fake_sess.get.side_effect = [r_503, r_list_ok]
        fake_sess.put.side_effect = [r_503, r_put_ok]

        with mock.patch("utils.s3_client.time.sleep"):
            listed = s3_client.list_objects(fake_sess, cfg, prefix="objects/")
            s3_client.upload_bytes(fake_sess, cfg, "objects/abc", b"xyz")

        self.assertIn("objects/abc", listed)
        self.assertEqual(listed["objects/abc"]["size"], 3)
        self.assertEqual(fake_sess.get.call_count, 2)
        self.assertEqual(fake_sess.put.call_count, 2)

    def test_backup_restore_allows_moved_server_when_cluster_id_matches_and_api_tags_cluster_id(self):
        import utils.backup_manager as backup_manager
        from utils.cluster_api import handle_cluster_post
        from utils.cluster_state import get_or_create_local_token, save_cluster_config

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            srv1 = tmp / "smp-old" / "server"
            bkp = tmp / "smp-old" / "backups"
            (srv1 / "world").mkdir(parents=True)
            (srv1 / "world" / "level.dat").write_bytes(b"original-world")
            (srv1 / "server.properties").write_text("server-port=25565\n", encoding="utf-8")

            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(tmp / "state")}):
                os.environ.pop("MC_BASE_STATE_DIR", None)
                save_cluster_config({
                    "enabled": True,
                    "cluster_id": "cid-move-test",
                    "cluster_secret": "sec-" + "a" * 32,
                    "node_id": "node-a",
                    "node_name": "Node A",
                    "server_dir": str(srv1),
                    "backups_dir": str(bkp),
                })
                tok = get_or_create_local_token()
                req_body = json.dumps({"mode": "full"}).encode("utf-8")
                written = io.BytesIO()
                fake_handler = mock.MagicMock()
                fake_handler.client_address = ("127.0.0.1", 55556)
                fake_handler.headers = {
                    "Host": "127.0.0.1:7842",
                    "X-MC-Local-Token": tok,
                    "Content-Length": str(len(req_body)),
                }
                fake_handler.rfile = io.BytesIO(req_body)
                fake_handler.wfile = written
                fake_mc = mock.MagicMock()

                with mock.patch("utils.cluster_api.inspect_minecraft_runtime", return_value={"running": False}):
                    handled = handle_cluster_post(fake_handler, "/v1/local/backup", fake_mc)
                self.assertTrue(handled)
                resp = json.loads(written.getvalue().decode("utf-8"))
                self.assertTrue(resp["ok"], resp)
                arc = Path(resp["archive"])
                self.assertTrue(arc.is_file())

                # Simulate renamed/moved server directory with stale world contents
                srv2 = tmp / "smp-renamed" / "server"
                (srv2 / "world").mkdir(parents=True)
                (srv2 / "world" / "level.dat").write_bytes(b"stale-world")
                (srv2 / "server.properties").write_text("server-port=25565\n", encoding="utf-8")

                ok_wrong, msg_wrong = backup_manager.restore_tar_backup(arc, srv2, cluster_id="cid-OTHER")
                self.assertFalse(ok_wrong)
                self.assertIn("belongs to cluster 'cid-move-test'", msg_wrong)
                self.assertIn("Refusing cross-server restore", msg_wrong)

                ok_moved, msg_moved = backup_manager.restore_tar_backup(arc, srv2, cluster_id="cid-move-test")
                self.assertTrue(ok_moved, msg_moved)
                self.assertEqual((srv2 / "world" / "level.dat").read_bytes(), b"original-world")

    def test_backup_server_uid_prevents_cross_server_restore_and_diff_base_same_cluster_id(self):
        from utils import backup_manager

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            srv_a = tmp / "srv_a"
            srv_b = tmp / "srv_b"
            shared_bkp = tmp / "shared_backups"
            for srv, uid, payload in (
                (srv_a, "uid-server-aaa", b"world-from-A"),
                (srv_b, "uid-server-bbb", b"world-from-B"),
            ):
                (srv / "world").mkdir(parents=True)
                (srv / "world" / "level.dat").write_bytes(payload)
                (srv / "server.properties").write_text("server-port=25565\n", encoding="utf-8")
                (srv / ".pmw-server.json").write_text(
                    json.dumps({"server_uid": uid, "cluster_id": "my-smp"}),
                    encoding="utf-8",
                )

            arc_a = backup_manager.create_verified_tar_backup(srv_a, shared_bkp, cluster_id="my-smp")
            self.assertEqual(backup_manager.read_backup_owner_meta(arc_a)["server_uid"], "uid-server-aaa")

            # B's differential backup MUST NOT use A's full backup as base even with same cluster_id & backups_dir.
            res_b = backup_manager.create_differential_tar_backup(srv_b, shared_bkp, cluster_id="my-smp")
            self.assertEqual(res_b["kind"], "full")
            arc_b = Path(res_b["archive"])
            self.assertEqual(backup_manager.read_backup_owner_meta(arc_b)["server_uid"], "uid-server-bbb")

            # Restoring A's backup onto B without --force must fail and leave B's world intact.
            ok_x, msg_x = backup_manager.restore_tar_backup(arc_a, srv_b, cluster_id="my-smp")
            self.assertFalse(ok_x)
            self.assertIn("server_uid mismatch", msg_x)
            self.assertEqual((srv_b / "world" / "level.dat").read_bytes(), b"world-from-B")

            # Renamed folder keeping the same .pmw-server.json server_uid must still restore cleanly.
            srv_a_moved = tmp / "srv_a_renamed"
            srv_a.rename(srv_a_moved)
            (srv_a_moved / "world" / "level.dat").write_bytes(b"stale")
            ok_ok, msg_ok = backup_manager.restore_tar_backup(arc_a, srv_a_moved, cluster_id="my-smp")
            self.assertTrue(ok_ok, msg_ok)
            self.assertEqual((srv_a_moved / "world" / "level.dat").read_bytes(), b"world-from-A")

            # Explicit --force still overrides for intentional cloning/recovery.
            ok_f, msg_f = backup_manager.restore_tar_backup(arc_a, srv_b, cluster_id="my-smp", force=True)
            self.assertTrue(ok_f, msg_f)
            self.assertEqual((srv_b / "world" / "level.dat").read_bytes(), b"world-from-A")

    def test_local_start_timeout_rolls_back_only_when_agent_and_server_stopped(self):
        import requests
        import mc_cli
        from utils import cli_lifecycle

        cfg = {
            "enabled": True,
            "node_id": "n1",
            "node_name": "Host1",
            "cluster_id": "my-smp",
            "server_dir": "/tmp/nonexistent-pmw-srv",
            "server_jar": "server.jar",
            "tmux_session": "mc-test",
            "mc_port": 25565,
            "voicechat_port": 24454,
        }

        # 1. cmd_win_on: ReadTimeout + both agent dead and OS server stopped -> rolls back Cloud lock.
        with mock.patch.object(mc_cli, "has_cluster_perm", return_value=True), \
             mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")), \
             mock.patch.object(mc_cli, "_local_get", return_value=(200, {"runtime": {"running": False}})), \
             mock.patch.object(mc_cli, "_set_local_operation"), \
             mock.patch.object(mc_cli, "cmd_pre_start", return_value=0), \
             mock.patch.object(cli_lifecycle, "_execute_local_start", side_effect=requests.exceptions.ReadTimeout("timeout")), \
             mock.patch.object(mc_cli, "_agent_alive", return_value=False), \
             mock.patch("utils.process_guard.inspect_minecraft_runtime", return_value={"running": False}), \
             mock.patch.object(cli_lifecycle, "_rollback_failed_cloud_start") as m_rb:
            rc = cli_lifecycle.cmd_win_on(cfg, ["local"])
        self.assertEqual(rc, 1)
        m_rb.assert_called_once_with(cfg, target_mc_state="stopped")

        # 2. cmd_win_on: ReadTimeout + server STILL running -> MUST NOT roll back (split-brain guard).
        with mock.patch.object(mc_cli, "has_cluster_perm", return_value=True), \
             mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")), \
             mock.patch.object(mc_cli, "_local_get", return_value=(200, {"runtime": {"running": False}})), \
             mock.patch.object(mc_cli, "_set_local_operation"), \
             mock.patch.object(mc_cli, "cmd_pre_start", return_value=0), \
             mock.patch.object(cli_lifecycle, "_execute_local_start", side_effect=requests.exceptions.ReadTimeout("timeout")), \
             mock.patch.object(mc_cli, "_agent_alive", return_value=False), \
             mock.patch("utils.process_guard.inspect_minecraft_runtime", return_value={"running": True}), \
             mock.patch.object(cli_lifecycle, "_rollback_failed_cloud_start") as m_rb_skip:
            rc2 = cli_lifecycle.cmd_win_on(cfg, ["local"])
        self.assertEqual(rc2, 1)
        m_rb_skip.assert_not_called()

        # 3. cmd_win_on: ReadTimeout + agent still alive and unresponsive -> MUST NOT roll back.
        with mock.patch.object(mc_cli, "has_cluster_perm", return_value=True), \
             mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")), \
             mock.patch.object(mc_cli, "_local_get", side_effect=requests.exceptions.ReadTimeout("hung")), \
             mock.patch.object(mc_cli, "_set_local_operation"), \
             mock.patch.object(mc_cli, "cmd_pre_start", return_value=0), \
             mock.patch.object(cli_lifecycle, "_execute_local_start", side_effect=requests.exceptions.ReadTimeout("timeout")), \
             mock.patch.object(mc_cli, "_agent_alive", return_value=True), \
             mock.patch.object(cli_lifecycle, "_rollback_failed_cloud_start") as m_rb_hung:
            rc3 = cli_lifecycle.cmd_win_on(cfg, ["local"])
        self.assertEqual(rc3, 1)
        m_rb_hung.assert_not_called()

        # 4. cmd_win_resume: ReadTimeout + acquired_cloud=True + stopped -> rolls back to paused.
        with mock.patch.object(mc_cli, "has_cluster_perm", return_value=True), \
             mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")), \
             mock.patch.object(
                 mc_cli,
                 "_local_get",
                 return_value=(
                     200,
                     {
                         "ok": True,
                         "runtime": {"running": False},
                         "managed_running": False,
                         "ownership": {"mc_state": "paused", "paused_mode": "local", "paused_providers": []},
                     },
                 ),
             ), \
             mock.patch.object(mc_cli, "_set_local_operation"), \
             mock.patch.object(mc_cli, "load_ownership", return_value={"mc_state": "paused", "mode": "local", "providers": []}), \
             mock.patch.object(mc_cli, "cmd_pre_resume", return_value=(0, {"acquired_cloud": True})), \
             mock.patch.object(cli_lifecycle, "_execute_local_start", side_effect=requests.exceptions.ReadTimeout("timeout")), \
             mock.patch.object(mc_cli, "_agent_alive", return_value=False), \
             mock.patch("utils.process_guard.inspect_minecraft_runtime", return_value={"running": False}), \
             mock.patch.object(cli_lifecycle, "_rollback_failed_cloud_start") as m_rb_res, \
             mock.patch.object(mc_cli, "release_cloud_reservation"):
            rc4 = cli_lifecycle.cmd_win_resume(cfg, [])
        self.assertEqual(rc4, 1)
        m_rb_res.assert_called_once_with(cfg, target_mc_state="paused")

    def test_cli_handover_marks_cloud_stopped_synced_when_left_running(self):
        import mc_cli
        from utils.cluster_state import load_ownership, save_cluster_config, save_ownership

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            srv = tmp / "srv"
            (srv / "world").mkdir(parents=True)
            (srv / "world" / "level.dat").write_bytes(b"w")
            (srv / "server.properties").write_text("server-port=25565\n", encoding="utf-8")

            with mock.patch.dict(os.environ, {"MC_CLUSTER_STATE_DIR": str(tmp / "state")}):
                os.environ.pop("MC_BASE_STATE_DIR", None)
                cfg = save_cluster_config({
                    "enabled": True,
                    "cluster_id": "cid-ho-cli",
                    "cluster_secret": "sec-" + "a" * 32,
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
                    "cluster_id": "cid-ho-cli",
                    "owner_id": "node-a",
                    "epoch": 4,
                    "mc_state": "stopped",
                })
                sha = "a" * 64
                with mock.patch("mc_cli.ensure_local_agent", return_value=True), \
                     mock.patch("mc_cli.perform_handover_to_me", return_value=(True, "Handover complete", {"last_manifest_sha256": sha, "last_backup_file": ""})), \
                     mock.patch("mc_cli.inspect_minecraft_runtime", return_value={"running": False}), \
                     mock.patch("mc_cli.fetch_cloud_state", return_value=(True, "ok", {"owner_id": "node-b", "mc_state": "running"})), \
                     mock.patch("mc_cli.mark_cloud_stopped", return_value=(True, "ok", {"epoch": 5})) as m_stop, \
                     mock.patch("mc_cli.mark_cloud_synced", return_value=(True, "ok", {"epoch": 6})) as m_sync:
                    rc = mc_cli.main(["handover"])

                self.assertEqual(rc, 0)
                m_stop.assert_called_once_with(cfg)
                m_sync.assert_called_once_with(cfg, manifest_sha256=sha, backup_file="", expected_epoch=5)
                own_after = load_ownership(cfg)
                self.assertEqual(own_after["mc_state"], "stopped")
                self.assertEqual(own_after["epoch"], 6)


if __name__ == "__main__":
    unittest.main()
