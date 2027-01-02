"""Regression tests for final cli_lifecycle, wake_proxy, cluster_api, and cli_pairing audit fixes."""
from __future__ import annotations

import json
import types
from pathlib import Path
from unittest import mock

import mc_cli
from utils import cli_lifecycle, cli_pairing, cluster_api, cluster_state
from utils.wake_proxy import WakeProxyManager


def test_wake_proxy_resume_returns_status_dict(tmp_path: Path):
    cfg = {
        "enabled": False,
        "mc_port": 0,
        "wake_on_join": False,
        "wake_mode": "local",
        "wake_cooldown_seconds": 90,
        "server_dir": str(tmp_path),
    }
    fake_mc = types.SimpleNamespace(is_running=lambda: False)
    mgr = WakeProxyManager(
        fake_mc,
        cfg_loader=lambda: cfg,
        runtime_inspector=lambda _c: {"running": False},
        state_dir=tmp_path,
    )
    res = mgr.resume()
    assert isinstance(res, dict)
    assert "enabled" in res and "listening" in res


def test_rollback_failed_cloud_start_does_not_poison_local_state_on_409(tmp_path: Path, monkeypatch):
    prof = tmp_path / "prof"
    prof.mkdir()
    monkeypatch.setenv("MC_BASE_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(prof))
    monkeypatch.delenv("MC_SERVER_PROFILE", raising=False)

    cfg = {
        "enabled": True,
        "cluster_id": "c1",
        "node_id": "host-a",
        "node_name": "Host A",
        "cloud_coordinator_url": "https://coord.example",
        "cloud_auth_mode": "presign",
        "cluster_secret": "s" * 32,
        "server_dir": str(tmp_path),
        "backups_dir": str(tmp_path / "backups"),
    }
    cluster_state.save_cluster_config(cfg)
    cluster_state.save_ownership({
        "cluster_id": "c1",
        "epoch": 5,
        "owner_id": "host-a",
        "owner_name": "Host A",
        "mc_state": "stopped",
        "transfer_state": "idle",
        "last_manifest_sha256": "1" * 64,
    })

    monkeypatch.setattr(
        mc_cli,
        "abort_cloud_start",
        lambda _cfg: (False, "Ownership changed", {"epoch": 6, "owner_id": "host-b", "owner_name": "Host B", "manifest_sha256": "2" * 64}),
    )
    cli_lifecycle._rollback_failed_cloud_start(cfg, target_mc_state="paused")
    own_after = cluster_state.load_ownership(cfg)
    assert own_after["last_manifest_sha256"] == "1" * 64
    assert own_after["owner_id"] == "host-a"
    assert own_after["mc_state"] == "stopped"


def test_local_start_rejects_during_active_backup_or_restore(tmp_path: Path, monkeypatch):
    prof = tmp_path / "prof"
    prof.mkdir()
    monkeypatch.setattr(cluster_state, "get_cluster_state_dir", lambda: prof)
    monkeypatch.setattr(cluster_api, "get_cluster_state_dir", lambda: prof)
    cluster_state.save_cluster_config({"enabled": False, "cluster_id": "c1", "node_id": "a", "server_dir": str(tmp_path), "mc_port": 25565})
    cluster_api.set_active_operation(prof, state="backup", detail="archiving", ttl_s=60.0)

    class _FakeHandler:
        headers = {}
        resp = None

    monkeypatch.setattr(cluster_api, "_require_local_auth", lambda _h: True)
    monkeypatch.setattr(cluster_api, "_read_raw_body", lambda _h: b"{}")
    monkeypatch.setattr(cluster_api, "_send_json", lambda h, obj, code=200: setattr(h, "resp", (code, obj)))
    try:
        h = _FakeHandler()
        assert cluster_api.handle_cluster_post(h, "/v1/local/start", None)
        assert h.resp[0] == 409
        assert "backup" in h.resp[1]["msg"].lower()
    finally:
        cluster_api.set_active_operation(prof, state="idle")


def test_cmd_win_off_marks_pending_sync_when_cloud_unreachable_after_status_fail(tmp_path: Path, monkeypatch):
    prof = tmp_path / "prof"
    prof.mkdir()
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(prof))
    monkeypatch.delenv("MC_SERVER_PROFILE", raising=False)
    monkeypatch.delenv("MC_BASE_STATE_DIR", raising=False)

    cfg = {
        "enabled": True,
        "cluster_id": "c1",
        "node_id": "owner-a",
        "node_name": "Owner A",
        "cluster_owner": "owner-a",
        "admins": ["owner-a"],
        "cloud_coordinator_url": "https://coord.example",
        "cloud_auth_mode": "presign",
        "cluster_secret": "s" * 32,
        "server_dir": str(tmp_path),
        "backups_dir": str(tmp_path / "backups"),
    }
    cluster_state.save_cluster_config(cfg)
    cluster_state.save_ownership({"cluster_id": "c1", "epoch": 1, "owner_id": "owner-a", "mc_state": "running", "transfer_state": "idle"})

    stop_timeouts = []
    monkeypatch.setattr(mc_cli, "ensure_local_agent", lambda _cfg: (True, "OK"))
    monkeypatch.setattr(mc_cli, "_local_get", lambda _cfg, _path: (504, {"ok": False}))
    monkeypatch.setattr(
        mc_cli,
        "_local_post",
        lambda _cfg, _path, _body, timeout=60.0: (stop_timeouts.append(timeout) or (200, {"ok": True})),
    )
    monkeypatch.setattr(mc_cli, "_set_local_operation", lambda *_a, **_kw: None)
    monkeypatch.setattr(mc_cli, "_stop_systemd_playit_if_needed", lambda: True)
    monkeypatch.setattr(mc_cli, "ui_is_live", lambda: False)
    monkeypatch.setattr(mc_cli, "fetch_cloud_state", lambda _cfg: (False, "network down", {}))

    rc = cli_lifecycle.cmd_win_off(cfg)
    assert rc == 1
    assert stop_timeouts[0] == 200.0
    assert cluster_state.load_ownership(cfg).get("pending_cloud_sync") is True


def test_cli_pairing_peer_add_remove_owner_leave_and_pair_init_guards(tmp_path: Path, monkeypatch):
    prof = tmp_path / "prof"
    prof.mkdir()
    monkeypatch.setenv("MC_CLUSTER_STATE_DIR", str(prof))
    monkeypatch.delenv("MC_SERVER_PROFILE", raising=False)
    monkeypatch.delenv("MC_BASE_STATE_DIR", raising=False)

    base_cfg = {
        "enabled": True,
        "cluster_id": "c1",
        "node_id": "admin-b",
        "node_name": "Admin B",
        "cluster_owner": "owner-a",
        "admins": ["owner-a", "admin-b"],
        "revoked_peers": ["kicked-x"],
        "cloud_coordinator_url": "https://coord.example",
        "cloud_auth_mode": "presign",
        "cluster_secret": "s" * 32,
        "server_dir": str(tmp_path),
        "backups_dir": str(tmp_path / "backups"),
        "peers": {
            "owner-a": {"name": "Owner A", "endpoints": ["100.0.0.1:7842"], "port": 7842, "public_key": "K" * 43},
            "bob": {"name": "Bob", "endpoints": ["100.0.0.2:7842"], "port": 7842, "public_key": "B" * 43},
        },
    }
    cluster_state.save_cluster_config(base_cfg)

    # 1. peer-add blocked for non-admin member
    member_cfg = dict(base_cfg, node_id="member-c", admins=["owner-a"])
    args_add = types.SimpleNamespace(id="rogue", name="Rogue", ip=["100.0.0.9"], port=7842)
    assert cli_pairing.cmd_peer_add(member_cfg, args_add) == 1

    # 2. peer-add refuses revoked peer without calling register_cloud_peer
    reg_calls = []
    monkeypatch.setattr(mc_cli, "register_cloud_peer", lambda *a, **kw: (reg_calls.append(kw) or (True, "OK", {})))
    args_rev = types.SimpleNamespace(id="kicked-x", name="Kicked", ip=["100.0.0.9"], port=7842)
    assert cli_pairing.cmd_peer_add(dict(base_cfg), args_rev) == 1
    assert reg_calls == []

    # 3. peer-remove refuses removing owner or self
    assert cli_pairing.cmd_peer_remove(dict(base_cfg), "owner-a") == 1
    assert cli_pairing.cmd_peer_remove(dict(base_cfg), "admin-b") == 1

    # 4. peer-remove aborts without deleting local peer when Worker rejects
    monkeypatch.setattr(mc_cli, "remove_cloud_peer", lambda *_a, **_kw: (False, "Forbidden", {}))
    assert cli_pairing.cmd_peer_remove(dict(base_cfg), "bob") == 1
    assert "bob" in cluster_state.load_cluster_config()["peers"]

    # 5. cmd_leave preserves cluster_secret when Worker rejects remove-peer
    monkeypatch.setattr(mc_cli, "inspect_minecraft_runtime", lambda *_a, **_kw: {"running": False})
    monkeypatch.setattr(mc_cli, "fetch_cloud_state", lambda _cfg: (True, "", {"owner_id": "owner-a", "mc_state": "stopped", "sync_state": "synced"}))
    monkeypatch.setattr(cli_pairing, "_post_to_peers_parallel", lambda *_a, **_kw: [])
    assert cli_pairing.cmd_leave(dict(base_cfg), force_abandon=False) == 1
    assert cluster_state.load_cluster_config()["cluster_secret"] == "s" * 32

    # 6. cmd_owner reverts and returns 1 on HTTP 400 message without "Owner" or "HTTP 403"
    owner_cfg = dict(base_cfg, node_id="owner-a", cluster_owner="owner-a")
    cluster_state.save_cluster_config(owner_cfg)
    monkeypatch.setattr(mc_cli, "set_cloud_owner", lambda *_a, **_kw: (False, "Cannot transfer ownership to 'bob' without a pinned Ed25519 key", {}))
    assert cli_pairing.cmd_owner(owner_cfg, ["transfer", "bob"]) == 1
    assert cluster_state.load_cluster_config()["cluster_owner"] == "owner-a"

    # 7. cmd_pair_init preserves existing peer public_key and blocks revoked peer_id
    monkeypatch.setattr(mc_cli, "ensure_local_agent", lambda _cfg: (True, "OK"))
    monkeypatch.setattr(mc_cli, "fetch_cloud_state", lambda _cfg: (True, "", {"revoked_peers": ["kicked-x"]}))
    monkeypatch.setattr(mc_cli, "fetch_cloud_capabilities", lambda _cfg: (True, "", {"cloud_presign": True}))
    monkeypatch.setattr(mc_cli, "_detect_local_endpoints", lambda _p: ["100.0.0.1:7842"])
    init_rev = types.SimpleNamespace(
        my_id="", my_name="", port=7842, my_ip="", peer_id="kicked-x", peer_name="", peer_ip="100.0.0.9",
        coordinator_url=None, reset=False, append=True, invite=False, non_interactive=True,
    )
    assert cli_pairing.cmd_pair_init(cluster_state.load_cluster_config(), init_rev) == 1
    init_upd = types.SimpleNamespace(
        my_id="", my_name="", port=7842, my_ip="", peer_id="bob", peer_name="", peer_ip="100.0.0.99",
        coordinator_url=None, reset=False, append=True, invite=False, non_interactive=True,
    )
    with mock.patch("builtins.print"):
        assert cli_pairing.cmd_pair_init(cluster_state.load_cluster_config(), init_upd) == 0
    saved_bob = cluster_state.load_cluster_config()["peers"]["bob"]
    assert saved_bob["public_key"] == "B" * 43
    assert saved_bob["name"] == "Bob"
