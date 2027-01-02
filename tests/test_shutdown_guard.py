"""Tests for the best-effort OS Shutdown Guard and graceful shutdown sync."""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from utils.cluster_state import load_cluster_config, load_ownership, save_ownership
from utils.shutdown_guard import ShutdownInhibitor, graceful_stop_and_sync


class _FakeProc:
    def __init__(self, alive: bool = True) -> None:
        self._alive = alive
        self.terminated = False
        self.killed = False

    def poll(self):
        return None if self._alive else 1

    def terminate(self):
        self.terminated = True
        self._alive = False

    def kill(self):
        self.killed = True
        self._alive = False

    def wait(self, timeout=None):
        return 0


class _FakeMc:
    def __init__(self, running: bool = True, stop_ok: bool = True) -> None:
        self.running = running
        self.stop_ok = stop_ok
        self.stop_calls = 0

    def is_running(self) -> bool:
        return self.running

    def stop(self, timeout_seconds=120.0, force_kill_on_timeout=False) -> bool:
        self.stop_calls += 1
        if self.stop_ok:
            self.running = False
        return self.stop_ok


class ShutdownGuardTests(unittest.TestCase):
    def test_linux_inhibitor_prefers_block_and_falls_back_to_delay(self):
        calls = []
        procs = []

        def _popen_block_ok(cmd, **_kw):
            calls.append(cmd)
            p = _FakeProc(alive=True)
            procs.append(p)
            return p

        g = ShutdownInhibitor(platform_name="linux", inhibit_bin="/usr/bin/systemd-inhibit", popen_fn=_popen_block_ok)
        self.assertFalse(g.is_active())
        self.assertTrue(g.acquire("Saving world"))
        self.assertTrue(g.is_active())
        self.assertEqual(g.status()["mode"], "block")
        self.assertIn("--mode=block", calls[0])
        self.assertNotIn("infinity", " ".join(calls[0]))
        self.assertIn(f"kill -0 {os.getpid()}", " ".join(calls[0]))
        # Second acquire is idempotent.
        self.assertTrue(g.acquire("Saving world"))
        self.assertEqual(len(calls), 1)
        # Release terminates child cleanly.
        g.release()
        self.assertFalse(g.is_active())
        self.assertTrue(procs[0].terminated)

        # Fallback to --mode=delay when --mode=block exits immediately (polkit denied).
        calls2 = []

        def _popen_fallback(cmd, **_kw):
            calls2.append(cmd)
            return _FakeProc(alive=("--mode=delay" in cmd))

        g2 = ShutdownInhibitor(platform_name="linux", inhibit_bin="/usr/bin/systemd-inhibit", popen_fn=_popen_fallback)
        self.assertTrue(g2.acquire("Saving world"))
        self.assertEqual(g2.status()["mode"], "delay")
        self.assertEqual(len(calls2), 2)
        g2.release()
        self.assertFalse(g2.is_active())

    def test_linux_inhibitor_missing_binary_is_noop(self):
        g = ShutdownInhibitor(platform_name="linux", inhibit_bin="")
        self.assertFalse(g.acquire("Saving world"))
        self.assertFalse(g.is_active())
        g.release()

    def test_linux_real_systemd_inhibit_acquire_and_release(self):
        if os.name == "nt" or not shutil.which("systemd-inhibit"):
            self.skipTest("systemd-inhibit not available")
        g = ShutdownInhibitor(platform_name="linux")
        try:
            ok = g.acquire("PassMyWorld unit test")
            if ok:
                self.assertTrue(g.is_active())
                self.assertIn(g.status()["mode"], ("block", "delay"))
        finally:
            g.release()
        self.assertFalse(g.is_active())

    def test_sync_releases_when_not_needed(self):
        p_box = []

        def _popen(_cmd, **_kw):
            p = _FakeProc(alive=True)
            p_box.append(p)
            return p

        g = ShutdownInhibitor(platform_name="linux", inhibit_bin="/usr/bin/systemd-inhibit", popen_fn=_popen)
        self.assertFalse(g.sync(False))
        self.assertEqual(p_box, [])
        self.assertTrue(g.sync(True))
        self.assertTrue(g.is_active())
        self.assertFalse(g.sync(False))
        self.assertFalse(g.is_active())
        self.assertTrue(p_box[0].terminated)

    def test_graceful_stop_and_sync_stops_updates_ownership_and_pushes(self):
        tmp = Path(tempfile.mkdtemp(prefix="pmw_sdg_"))
        orig = dict(os.environ)
        try:
            os.environ["MC_CLUSTER_STATE_DIR"] = str(tmp)
            os.environ["MC_BASE_STATE_DIR"] = str(tmp / "base")
            cfg = load_cluster_config()
            self.assertTrue(cfg["shutdown_guard_enabled"])
            cfg.update({"enabled": True, "node_id": "alex", "cluster_id": "c1"})
            own = load_ownership(cfg)
            own.update({"owner_id": "alex", "mc_state": "running", "mc_pid": 12345})
            save_ownership(own)

            mc = _FakeMc(running=True, stop_ok=True)
            prov_stopped = []
            pushed = []

            ok, msg = graceful_stop_and_sync(
                mc,
                cfg_loader=lambda: dict(cfg),
                providers_stop=lambda: prov_stopped.append(True),
                cloud_push=lambda c: (pushed.append(c["node_id"]), (True, "synced"))[1],
            )
            self.assertTrue(ok)
            self.assertIn("synced", msg)
            self.assertEqual(mc.stop_calls, 1)
            self.assertEqual(prov_stopped, [True])
            self.assertEqual(pushed, ["alex"])
            own_after = load_ownership(cfg)
            self.assertEqual(own_after["mc_state"], "stopped")
            self.assertIsNone(own_after["mc_pid"])

            # If Minecraft fails to stop cleanly, do NOT push cloud or claim stopped.
            mc_stuck = _FakeMc(running=True, stop_ok=False)
            pushed2 = []
            ok2, _ = graceful_stop_and_sync(
                mc_stuck,
                cfg_loader=lambda: dict(cfg),
                cloud_push=lambda c: (pushed2.append(c), (True, "synced"))[1],
            )
            self.assertFalse(ok2)
            self.assertEqual(pushed2, [])
        finally:
            os.environ.clear()
            os.environ.update(orig)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_non_owner_skips_cloud_push_on_shutdown(self):
        tmp = Path(tempfile.mkdtemp(prefix="pmw_sdg_no_"))
        orig = dict(os.environ)
        try:
            os.environ["MC_CLUSTER_STATE_DIR"] = str(tmp)
            os.environ["MC_BASE_STATE_DIR"] = str(tmp / "base")
            cfg = load_cluster_config()
            cfg.update({"enabled": True, "node_id": "sam", "cluster_id": "c1"})
            own = load_ownership(cfg)
            own.update({"owner_id": "alex", "mc_state": "running"})
            save_ownership(own)

            pushed = []
            ok, _ = graceful_stop_and_sync(
                _FakeMc(running=True, stop_ok=True),
                cfg_loader=lambda: dict(cfg),
                cloud_push=lambda c: (pushed.append(c), (True, "synced"))[1],
            )
            self.assertTrue(ok)
            self.assertEqual(pushed, [])
        finally:
            os.environ.clear()
            os.environ.update(orig)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_cloud_shutdown_sync_checks_cloud_owner_and_passes_expected_epoch(self):
        tmp = Path(tempfile.mkdtemp(prefix="pmw_sdg_ep_"))
        orig = dict(os.environ)
        try:
            os.environ["MC_CLUSTER_STATE_DIR"] = str(tmp)
            os.environ["MC_BASE_STATE_DIR"] = str(tmp / "base")
            cfg = load_cluster_config()
            cfg.update({"enabled": True, "node_id": "alex", "cluster_id": "c1"})
            own = load_ownership(cfg)
            own.update({"owner_id": "alex", "mc_state": "running"})
            save_ownership(own)

            # Case 1: Friend B recovered ownership in Cloud while A was offline -> MUST NOT push!
            with mock.patch("utils.cloud_sync.cloud_configured", return_value=True), \
                 mock.patch("utils.cloud_sync.mark_cloud_stopped", return_value=(False, "Owner is bob", {"owner_id": "bob", "epoch": 12})), \
                 mock.patch("utils.cloud_sync.push_server_to_cloud") as m_push:
                ok, msg = graceful_stop_and_sync(_FakeMc(running=True, stop_ok=True), cfg_loader=lambda: dict(cfg))
            self.assertTrue(ok)
            self.assertIn("sync deferred", msg)
            m_push.assert_not_called()

            # Case 2: mark_cloud_stopped returned ok with a different owner -> MUST NOT push!
            with mock.patch("utils.cloud_sync.cloud_configured", return_value=True), \
                 mock.patch("utils.cloud_sync.mark_cloud_stopped", return_value=(True, "ok", {"owner_id": "bob", "epoch": 12})), \
                 mock.patch("utils.cloud_sync.push_server_to_cloud") as m_push:
                ok, msg = graceful_stop_and_sync(_FakeMc(running=True, stop_ok=True), cfg_loader=lambda: dict(cfg))
            self.assertTrue(ok)
            self.assertIn("bob", msg)
            m_push.assert_not_called()

            # Case 3: A is still cloud owner -> passes expected_epoch and unpacks 3-tuple cleanly!
            with mock.patch("utils.cloud_sync.cloud_configured", return_value=True), \
                 mock.patch("utils.cloud_sync.mark_cloud_stopped", return_value=(True, "ok", {"owner_id": "alex", "epoch": 42})), \
                 mock.patch("utils.cloud_sync.push_server_to_cloud", return_value=(True, "uploaded", {"manifest_sha256": "abc"})) as m_push:
                ok, msg = graceful_stop_and_sync(_FakeMc(running=True, stop_ok=True), cfg_loader=lambda: dict(cfg))
            self.assertTrue(ok)
            self.assertIn("uploaded", msg)
            m_push.assert_called_once()
            self.assertEqual(m_push.call_args.kwargs.get("expected_epoch"), 42)
        finally:
            os.environ.clear()
            os.environ.update(orig)
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
