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


if __name__ == "__main__":
    unittest.main()
