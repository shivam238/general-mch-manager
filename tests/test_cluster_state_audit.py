"""Regression tests for cluster_state.py and cluster_api.py audit fixes."""
from __future__ import annotations

import json
from pathlib import Path

from utils import cluster_api, cluster_state


def test_migrate_legacy_root_profile_preserves_ed25519_keypair(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("MC_BASE_STATE_DIR", str(tmp_path))
    monkeypatch.delenv("MC_SERVER_PROFILE", raising=False)
    monkeypatch.delenv("MC_CLUSTER_STATE_DIR", raising=False)
    monkeypatch.delenv("MC_AGENT_PINNED_PROFILE", raising=False)

    key_data = {"seed": "A" * 43, "public_key": "B" * 43}
    (tmp_path / "cluster_config.json").write_text(
        json.dumps({"enabled": True, "cluster_id": "legacy-smp", "node_id": "owner-1"}),
        encoding="utf-8",
    )
    (tmp_path / "cluster_ownership.json").write_text(
        json.dumps({"epoch": 4, "owner_id": "owner-1"}),
        encoding="utf-8",
    )
    (tmp_path / "node_ed25519.json").write_text(json.dumps(key_data), encoding="utf-8")

    slug = cluster_state.migrate_legacy_root_profile()
    assert slug == "legacy-smp"
    migrated_key = tmp_path / "profiles" / "legacy-smp" / "node_ed25519.json"
    assert migrated_key.is_file()
    assert not (tmp_path / "node_ed25519.json").exists()
    assert json.loads(migrated_key.read_text(encoding="utf-8")) == key_data


def test_remove_legacy_root_profile_deletes_ed25519_keypair(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("MC_BASE_STATE_DIR", str(tmp_path))
    monkeypatch.delenv("MC_SERVER_PROFILE", raising=False)
    monkeypatch.delenv("MC_CLUSTER_STATE_DIR", raising=False)
    monkeypatch.delenv("MC_AGENT_PINNED_PROFILE", raising=False)

    (tmp_path / "cluster_config.json").write_text(
        json.dumps({"enabled": True, "cluster_id": "old-smp", "node_id": "owner-1"}),
        encoding="utf-8",
    )
    (tmp_path / "node_ed25519.json").write_text(
        json.dumps({"seed": "A" * 43, "public_key": "B" * 43}),
        encoding="utf-8",
    )
    monkeypatch.setattr(cluster_state, "migrate_legacy_root_profile", lambda: None)

    ok, msg = cluster_state.remove_server_profile("old-smp")
    assert ok, msg
    assert not (tmp_path / "node_ed25519.json").exists()


def test_explicit_empty_node_id_fails_closed_on_owner_host():
    owner_cfg = {
        "enabled": True,
        "node_id": "owner-1",
        "cluster_owner": "owner-1",
        "admins": ["owner-1"],
    }
    # Implicit local host check (node_id=None) still works
    assert cluster_state.is_cluster_owner(owner_cfg) is True
    assert cluster_state.is_cluster_admin(owner_cfg) is True
    assert cluster_state.has_cluster_perm(owner_cfg, "can_host") is True

    # Explicit empty / whitespace node_id must NEVER fall back to local owner
    for bad_id in ("", "   "):
        assert cluster_state.is_cluster_owner(owner_cfg, bad_id) is False
        assert cluster_state.is_cluster_admin(owner_cfg, bad_id) is False
        assert cluster_state.has_cluster_perm(owner_cfg, "can_host", bad_id) is False
        assert cluster_state.has_cluster_perm(owner_cfg, "can_backup", bad_id) is False
        assert all(v is False for v in cluster_state.get_member_permissions(owner_cfg, bad_id).values())


def test_evaluate_local_start_safety_skips_revoked_peers(monkeypatch):
    queried = []

    def _fake_query(_cfg, pid, timeout=5.0):
        queried.append(pid)
        return True, "OK", {"ownership": {"epoch": 99, "owner_id": pid}, "runtime": {"running": True}}

    monkeypatch.setattr(cluster_state, "query_peer_status", _fake_query)
    cfg = {
        "enabled": True,
        "cluster_id": "c1",
        "node_id": "owner-1",
        "node_name": "Owner",
        "cluster_secret": "s" * 32,
        "revoked_peers": ["kicked-peer"],
        "peers": {
            "kicked-peer": {"name": "Kicked", "endpoints": ["10.0.0.2:7842"]},
        },
    }
    own = {"owner_id": "owner-1", "epoch": 5, "transfer_state": "idle", "mc_state": "stopped"}
    res = cluster_state.evaluate_local_start_safety(cfg, own, {"running": False})
    assert res["can_start"] is True
    assert queried == []


def test_owner_transfer_rejects_revoked_and_unpinned_peers(tmp_path: Path, monkeypatch):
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
        "admins": ["owner-a", "revoked-adm"],
        "revoked_peers": ["revoked-adm"],
        "peers": {
            "unpinned-b": {"name": "Unpinned B"},
            "revoked-adm": {"name": "Revoked", "public_key": "K" * 43},
        },
    }
    cluster_state.save_cluster_config(cfg)

    class _FakeHandler:
        def __init__(self, body_obj):
            self.headers = {"X-MC-Cluster-Sender": "owner-a"}
            self.raw_body = json.dumps(body_obj).encode("utf-8")
            self.resp = None

    monkeypatch.setattr(cluster_api, "_send_json", lambda h, obj, code=200: setattr(h, "resp", (code, obj)))
    monkeypatch.setattr(cluster_api, "_read_raw_body", lambda h: h.raw_body)
    monkeypatch.setattr(cluster_api, "_verify_cluster_auth", lambda *_a, **_kw: (True, cfg))
    monkeypatch.setattr(cluster_api, "_verify_sender_identity_ed25519", lambda *_a, **_kw: (True, "OK"))

    h_rev = _FakeHandler({"new_owner": "revoked-adm"})
    assert cluster_api.handle_cluster_post(h_rev, "/v1/cluster/owner-transfer", None)
    assert h_rev.resp[0] == 400
    assert "revoked" in h_rev.resp[1]["msg"].lower()

    h_unpin = _FakeHandler({"new_owner": "unpinned-b"})
    assert cluster_api.handle_cluster_post(h_unpin, "/v1/cluster/owner-transfer", None)
    assert h_unpin.resp[0] == 400
    assert "pinned" in h_unpin.resp[1]["msg"].lower()


def test_peer_join_rejects_unsigned_public_key_pinning(tmp_path: Path, monkeypatch):
    prof_dir = tmp_path / "prof"
    prof_dir.mkdir()
    monkeypatch.setattr(cluster_state, "get_cluster_state_dir", lambda: prof_dir)
    monkeypatch.setattr(cluster_api, "get_cluster_state_dir", lambda: prof_dir)
    secret = "s" * 32
    cfg = {
        "enabled": True,
        "cluster_id": "c1",
        "node_id": "owner-a",
        "cluster_owner": "owner-a",
        "cluster_secret": secret,
        "admins": ["owner-a"],
        "peers": {},
    }
    cluster_state.save_cluster_config(cfg)
    raw = json.dumps({
        "node_id": "friend-new",
        "name": "Friend",
        "endpoints": ["100.1.2.3:7842"],
        "port": 7842,
        "public_key": "ATTACKER_KEY",
    }).encode("utf-8")
    hdrs = cluster_state.sign_cluster_headers(secret, "POST", "/v1/cluster/peer-join", raw, sender_id="friend-new")
    # Strip Ed25519 signature header while keeping public_key in body
    hdrs.pop(cluster_state.NODE_SIG_HEADER, None)

    class _FakeHandler:
        headers = hdrs
        resp = None

    monkeypatch.setattr(cluster_api, "_send_json", lambda h, obj, code=200: setattr(h, "resp", (code, obj)))
    monkeypatch.setattr(cluster_api, "_read_raw_body", lambda _h: raw)

    h = _FakeHandler()
    assert cluster_api.handle_cluster_post(h, "/v1/cluster/peer-join", None)
    assert h.resp[0] == 403
    assert "friend-new" not in (cluster_state.load_cluster_config().get("peers") or {})


def test_local_start_resumes_wake_on_external_running_409(tmp_path: Path, monkeypatch):
    prof_dir = tmp_path / "prof"
    prof_dir.mkdir()
    monkeypatch.setattr(cluster_state, "get_cluster_state_dir", lambda: prof_dir)
    monkeypatch.setattr(cluster_api, "get_cluster_state_dir", lambda: prof_dir)
    cfg = {
        "enabled": False,
        "cluster_id": "c1",
        "node_id": "owner-a",
        "server_dir": str(tmp_path),
        "mc_port": 25565,
    }
    cluster_state.save_cluster_config(cfg)

    events = []

    class _FakeWake:
        def suspend(self):
            events.append("suspend")

        def resume(self):
            events.append("resume")

    class _FakeMc:
        def is_running(self):
            return False

    class _FakeHandler:
        headers = {}
        resp = None

    monkeypatch.setattr(cluster_api, "_require_local_auth", lambda _h: True)
    monkeypatch.setattr(cluster_api, "_read_raw_body", lambda _h: b"{}")
    monkeypatch.setattr(cluster_api, "_send_json", lambda h, obj, code=200: setattr(h, "resp", (code, obj)))
    monkeypatch.setattr(cluster_api, "inspect_minecraft_runtime", lambda *_a, **_kw: {"running": True})

    h = _FakeHandler()
    assert cluster_api.handle_cluster_post(h, "/v1/local/start", _FakeMc(), wake_proxy=_FakeWake())
    assert h.resp[0] == 409
    assert events == ["suspend", "resume"]


def test_local_backup_acquires_local_op_lock(tmp_path: Path, monkeypatch):
    prof_dir = tmp_path / "prof"
    prof_dir.mkdir()
    monkeypatch.setattr(cluster_state, "get_cluster_state_dir", lambda: prof_dir)
    monkeypatch.setattr(cluster_api, "get_cluster_state_dir", lambda: prof_dir)
    cfg = {
        "enabled": False,
        "cluster_id": "c1",
        "node_id": "owner-a",
        "server_dir": str(tmp_path),
        "backups_dir": str(tmp_path / "backups"),
        "mc_port": 25565,
    }
    cluster_state.save_cluster_config(cfg)

    lock_events = []

    class _SpyLock:
        def __enter__(self):
            lock_events.append("enter")
            return self

        def __exit__(self, *a):
            lock_events.append("exit")
            return False

    class _FakeHandler:
        headers = {}
        resp = None

    monkeypatch.setattr(cluster_api, "_local_op_lock", _SpyLock())
    monkeypatch.setattr(cluster_api, "_require_local_auth", lambda _h: True)
    monkeypatch.setattr(cluster_api, "_read_raw_body", lambda _h: b'{"mode":"diff"}')
    monkeypatch.setattr(cluster_api, "_send_json", lambda h, obj, code=200: setattr(h, "resp", (code, obj)))
    monkeypatch.setattr(cluster_api, "inspect_minecraft_runtime", lambda *_a, **_kw: (lock_events.append("rt") or {"running": False}))
    monkeypatch.setattr(
        cluster_api.backup_manager,
        "create_smart_backup",
        lambda *_a, **_kw: (lock_events.append("backup") or {"kind": "unchanged", "archive": None, "msg": "ok"}),
    )

    h = _FakeHandler()
    assert cluster_api.handle_cluster_post(h, "/v1/local/backup", None)
    assert h.resp[0] == 200
    assert lock_events == ["enter", "rt", "backup", "exit"]


def test_server_controller_log_patterns_ignore_chat_spoofing():
    from utils.server_controller import ServerController

    sc = ServerController()
    sc._update_player_tracking("[12:00:00] [Server thread/INFO]: Steve joined the game")
    sc._update_player_tracking("[12:00:01] [Server thread/INFO]: <Steve> x: Herobrine joined the game")
    sc._update_player_tracking("[12:00:02] [Server thread/INFO]: <Steve> There are 0 of a max of 20 players online")
    sc._update_player_tracking("[12:00:03] [Server thread/INFO]: <Alex> x: Steve left the game")
    sc._update_player_tracking("[12:00:04] [Server thread/INFO]: <Alex> x: Steve has the following entity data: {Health:1.0f, foodLevel:1, playerGameType:1}")
    assert sc.online_players == {"Steve"}
    assert "Herobrine" not in sc.online_players
    assert "Steve" not in sc.player_stats
