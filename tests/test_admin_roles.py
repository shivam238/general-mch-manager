import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from io import BytesIO
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _make_handler(method: str, path: str, body: bytes = b"", headers: dict[str, str] | None = None):
    hdrs = {"Content-Length": str(len(body))}
    if headers:
        hdrs.update(headers)

    class _FakeWFile(BytesIO):
        pass

    class _FakeHandler:
        def __init__(self):
            self.command = method
            self.path = path
            self.headers = hdrs
            self.rfile = BytesIO(body)
            self.wfile = _FakeWFile()
            self.client_address = ("127.0.0.1", 55555)
            self._status = None
            self._resp_headers = {}

        def send_response(self, code, message=None):
            self._status = code

        def send_header(self, k, v):
            self._resp_headers[k] = v

        def end_headers(self):
            pass

        def resp_json(self):
            return json.loads(self.wfile.getvalue().decode("utf-8") or "{}")

    return _FakeHandler()


class AdminRolesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pmw_admin_"))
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

    def test_is_cluster_admin_and_normalize(self):
        from utils.cluster_state import (
            has_cluster_perm,
            is_cluster_admin,
            is_cluster_owner,
            normalize_admins_list,
            normalize_member_permissions,
        )

        self.assertEqual(normalize_admins_list([" a ", "", "a", "b"]), ["a", "b"])
        self.assertEqual(normalize_admins_list("not-a-list"), [])
        self.assertEqual(
            normalize_member_permissions({"host-b": {"can_host": False, "bogus": True}}),
            {"host-b": {"can_host": False}},
        )

        # Disabled cluster -> everyone is owner/admin
        self.assertTrue(is_cluster_owner({"enabled": False, "node_id": "x", "cluster_owner": "y"}))
        self.assertTrue(is_cluster_admin({"enabled": False, "node_id": "x", "admins": ["y"]}))
        # Legacy enabled cluster with no owner/admins -> backward-compatible True
        self.assertTrue(is_cluster_owner({"enabled": True, "node_id": "x", "admins": []}))
        self.assertTrue(is_cluster_admin({"enabled": True, "node_id": "x", "admins": []}))
        # Enforced cluster with single owner + admin + member
        cfg = {
            "enabled": True,
            "node_id": "host-b",
            "cluster_owner": "host-a",
            "admins": ["host-a", "host-c"],
            "member_permissions": {"host-b": {"can_host": False, "can_invite": True}},
        }
        self.assertFalse(is_cluster_owner(cfg))
        self.assertFalse(is_cluster_admin(cfg))
        self.assertFalse(is_cluster_owner(cfg, "host-c"))
        self.assertTrue(is_cluster_admin(cfg, "host-c"))
        self.assertTrue(is_cluster_owner(cfg, "host-a"))
        self.assertFalse(has_cluster_perm(cfg, "can_host"))
        self.assertTrue(has_cluster_perm(cfg, "can_invite"))
        self.assertTrue(has_cluster_perm(cfg, "can_backup"))
        self.assertFalse(has_cluster_perm(cfg, "can_recover"))

    def test_pair_init_sets_creator_admin_and_pair_join_stays_member(self):
        import mc_cli
        from utils.cluster_state import load_cluster_config, save_cluster_config

        cfg = load_cluster_config()
        cfg["node_id"] = "creator-linux"
        cfg["display_name"] = "Creator"
        cfg["server_dir"] = str(self.srv)
        cfg["enabled"] = False
        save_cluster_config(cfg)

        with mock.patch.object(mc_cli, "collect_tailscale_info", return_value={"ip": "100.64.0.1", "connected": True}), \
             mock.patch("builtins.print") as m_print:
            rc = mc_cli.main(["pair-init", "--invite"])
        self.assertEqual(rc, 0)

        updated = load_cluster_config()
        self.assertEqual(updated["admins"], ["creator-linux"])

        printed = "\n".join(" ".join(str(a) for a in c.args) for c in m_print.call_args_list)
        m_tok = re.search(r"MCHOST-PAIR-v1:[A-Za-z0-9_=-]+", printed)
        self.assertIsNotNone(m_tok, printed)
        tok_line = m_tok.group(0)
        payload = json.loads(base64.urlsafe_b64decode(tok_line.split("MCHOST-PAIR-v1:", 1)[1].encode("ascii")).decode("utf-8"))
        self.assertEqual(payload.get("admins"), ["creator-linux"])

        # Switch to a fresh friend profile directory and join with token
        friend_state = self.tmp / "state" / "mc-host-manager" / "profiles" / "friend"
        os.environ["MC_CLUSTER_STATE_DIR"] = str(friend_state)
        f_cfg = load_cluster_config()
        f_cfg["node_id"] = "friend-linux"
        f_cfg["display_name"] = "Friend"
        save_cluster_config(f_cfg)

        with mock.patch.object(mc_cli, "collect_tailscale_info", return_value={"ip": "100.64.0.2", "connected": True}), \
             mock.patch("utils.cli_pairing._post_to_peers_parallel", return_value=[("creator-linux", True, "ok")]), \
             mock.patch.object(mc_cli, "ensure_local_agent", return_value=(True, "ok")):
            rc_j = mc_cli.main(["pair-join", tok_line, "--smp-root", str(self.tmp / "friend_smp")])
        self.assertEqual(rc_j, 0)
        joined = load_cluster_config()
        self.assertEqual(joined["admins"], ["creator-linux"])
        self.assertFalse(mc_cli.is_cluster_admin(joined))
        self.assertTrue(bool(joined.get("public_key")))
        self.assertTrue(bool(joined["peers"]["creator-linux"].get("public_key")))

    def test_non_admin_cli_blocks_and_admin_promote_demote(self):
        import mc_cli
        from utils.cluster_state import load_cluster_config, save_cluster_config

        cfg = load_cluster_config()
        cfg.update({
            "enabled": True,
            "node_id": "friend-linux",
            "cluster_secret": "s" * 48,
            "admins": ["creator-linux"],
            "peers": {"creator-linux": {"name": "Creator", "endpoints": ["100.64.0.1:7842"]}},
            "server_dir": str(self.srv),
        })
        save_cluster_config(cfg)

        # Non-admin blocked from admin-only CLI commands
        self.assertEqual(mc_cli.main(["pair-init", "--invite"]), 1)
        self.assertEqual(mc_cli.main(["kick", "creator-linux"]), 1)
        self.assertEqual(mc_cli.main(["rotate-secret"]), 1)
        self.assertEqual(mc_cli.main(["recover", "--confirm-peer-offline"]), 1)
        self.assertEqual(mc_cli.main(["cloud-cleanup"]), 1)
        self.assertEqual(mc_cli.main(["admin", "add", "friend-linux"]), 1)
        self.assertEqual(mc_cli.main(["admin", "remove", "creator-linux"]), 1)

        # Non-admin CAN list admins
        self.assertEqual(mc_cli.main(["admin", "list"]), 0)

        # Now act as creator-linux (admin)
        cfg["node_id"] = "creator-linux"
        cfg["peers"] = {"friend-linux": {"name": "Friend", "endpoints": ["100.64.0.2:7842"]}}
        save_cluster_config(cfg)

        with mock.patch("utils.cli_pairing._post_to_peers_parallel", return_value=[]):
            # Cannot remove last admin
            self.assertEqual(mc_cli.main(["admin", "remove", "creator-linux"]), 1)
            self.assertEqual(load_cluster_config()["admins"], ["creator-linux"])

            # Promote friend-linux
            self.assertEqual(mc_cli.main(["admin", "add", "friend-linux"]), 0)
            self.assertEqual(load_cluster_config()["admins"], ["creator-linux", "friend-linux"])

            # Demote friend-linux
            self.assertEqual(mc_cli.main(["admin", "remove", "friend-linux"]), 0)
            self.assertEqual(load_cluster_config()["admins"], ["creator-linux"])

        # Legacy open cluster (admins=[]) -> `admin add <self>` must persist [my_id]
        cfg["admins"] = []
        save_cluster_config(cfg)
        with mock.patch("utils.cli_pairing._post_to_peers_parallel", return_value=[]):
            self.assertEqual(mc_cli.main(["admin", "add", "creator-linux"]), 0)
        self.assertEqual(load_cluster_config()["admins"], ["creator-linux"])

        # Cloud 403 rejection must revert local admins change
        with mock.patch.object(mc_cli, "cloud_configured", return_value=True), \
             mock.patch.object(mc_cli, "set_cloud_admins", return_value=(False, "HTTP 403: Admin permission required", {})):
            self.assertEqual(mc_cli.main(["admin", "add", "friend-linux"]), 1)
        self.assertEqual(load_cluster_config()["admins"], ["creator-linux"])

    def test_owner_hierarchy_transfer_and_member_permissions(self):
        import mc_cli
        from utils.cluster_state import load_cluster_config, save_cluster_config

        cfg = load_cluster_config()
        cfg.update({
            "enabled": True,
            "node_id": "owner-pc",
            "node_name": "Owner",
            "cluster_secret": "s" * 48,
            "cluster_owner": "owner-pc",
            "admins": ["owner-pc", "admin-pc"],
            "peers": {
                "admin-pc": {"name": "AdminFriend", "endpoints": ["100.64.0.2:7842"]},
                "member-pc": {"name": "MemberFriend", "endpoints": ["100.64.0.3:7842"]},
            },
            "server_dir": str(self.srv),
        })
        save_cluster_config(cfg)

        # Non-owner admin (admin-pc) CANNOT promote/demote admins, kick owner, or transfer owner
        cfg["node_id"] = "admin-pc"
        cfg["peers"] = {
            "owner-pc": {"name": "Owner", "endpoints": ["100.64.0.1:7842"]},
            "member-pc": {"name": "MemberFriend", "endpoints": ["100.64.0.3:7842"]},
        }
        save_cluster_config(cfg)
        self.assertEqual(mc_cli.main(["admin", "add", "member-pc"]), 1)
        self.assertEqual(mc_cli.main(["admin", "remove", "owner-pc"]), 1)
        self.assertEqual(mc_cli.main(["owner", "transfer", "admin-pc"]), 1)
        self.assertEqual(mc_cli.main(["kick", "owner-pc"]), 1)

        # Non-owner admin CAN change non-admin member permissions, but NOT owner's, own, or other admins' permissions
        cfg_two_adm = dict(cfg)
        cfg_two_adm["admins"] = ["owner-pc", "admin-pc", "admin-2"]
        cfg_two_adm["peers"] = {
            "owner-pc": {"name": "Owner", "endpoints": ["100.64.0.1:7842"]},
            "admin-2": {"name": "Admin2", "endpoints": ["100.64.0.4:7842"]},
            "member-pc": {"name": "MemberFriend", "endpoints": ["100.64.0.3:7842"]},
        }
        save_cluster_config(cfg_two_adm)
        self.assertEqual(mc_cli.main(["perms", "set", "owner-pc", "can_host=off"]), 1)
        self.assertEqual(mc_cli.main(["perms", "set", "admin-2", "can_recover=off"]), 1)
        self.assertEqual(mc_cli.main(["perms", "set", "admin-pc", "can_recover=off"]), 1)

        # Owner CAN restrict admin-pc's permissions, and that restriction enforces across CLI & has_cluster_perm
        o_two = load_cluster_config()
        o_two["node_id"] = "owner-pc"
        o_two["peers"] = {
            "admin-pc": {"name": "AdminFriend", "endpoints": ["100.64.0.2:7842"]},
            "admin-2": {"name": "Admin2", "endpoints": ["100.64.0.4:7842"]},
            "member-pc": {"name": "MemberFriend", "endpoints": ["100.64.0.3:7842"]},
        }
        save_cluster_config(o_two)
        with mock.patch("utils.cli_pairing._post_to_peers_parallel", return_value=[]):
            self.assertEqual(mc_cli.main(["perms", "set", "admin-pc", "can_recover=off", "can_cleanup=off"]), 0)
        restricted_admin_cfg = load_cluster_config()
        restricted_admin_cfg["node_id"] = "admin-pc"
        restricted_admin_cfg["peers"] = o_two["peers"]
        save_cluster_config(restricted_admin_cfg)
        self.assertFalse(mc_cli.has_cluster_perm(restricted_admin_cfg, "can_recover"))
        self.assertFalse(mc_cli.has_cluster_perm(restricted_admin_cfg, "can_cleanup"))
        self.assertTrue(mc_cli.has_cluster_perm(restricted_admin_cfg, "can_host"))
        self.assertEqual(mc_cli.main(["recover", "--confirm-peer-offline"]), 1)
        self.assertEqual(mc_cli.main(["cloud-cleanup"]), 1)

        # Restore admin-pc defaults and test normal member permission setting
        cfg["node_id"] = "admin-pc"
        cfg["admins"] = ["owner-pc", "admin-pc"]
        cfg["member_permissions"] = {}
        save_cluster_config(cfg)
        with mock.patch("utils.cli_pairing._post_to_peers_parallel", return_value=[]):
            self.assertEqual(mc_cli.main(["perms", "set", "member-pc", "can_host=off", "can_invite=on"]), 0)
        self.assertEqual(
            load_cluster_config()["member_permissions"]["member-pc"],
            {"can_host": False, "can_invite": True},
        )

        # Restricted member-pc blocked from on/backup/peer-remove/perms-set (non-admin vs non-admin/self)
        m_cfg = load_cluster_config()
        m_cfg["node_id"] = "member-pc"
        m_cfg["peers"] = {
            "owner-pc": {"name": "Owner", "endpoints": ["100.64.0.1:7842"]},
            "member-2": {"name": "Member2", "endpoints": ["100.64.0.5:7842"]},
        }
        save_cluster_config(m_cfg)
        self.assertEqual(mc_cli.main(["on"]), 1)
        self.assertEqual(mc_cli.main(["backup"]), 1)
        self.assertEqual(mc_cli.main(["peer-remove", "owner-pc"]), 1)
        self.assertEqual(mc_cli.main(["perms", "set", "member-2", "can_host=off"]), 1)
        self.assertEqual(mc_cli.main(["perms", "set", "member-pc", "can_invite=on"]), 1)

        # Legacy open cluster (owner="", admins=[]) -> perms set auto-seeds owner & admins so restriction enforces
        leg_cfg = load_cluster_config()
        leg_cfg["node_id"] = "owner-pc"
        leg_cfg["cluster_owner"] = ""
        leg_cfg["admins"] = []
        leg_cfg["member_permissions"] = {}
        leg_cfg["peers"] = {"member-pc": {"name": "MemberFriend", "endpoints": ["100.64.0.3:7842"]}}
        save_cluster_config(leg_cfg)
        with mock.patch("utils.cli_pairing._post_to_peers_parallel", return_value=[]):
            self.assertEqual(mc_cli.main(["perms", "set", "member-pc", "can_host=off"]), 0)
        seeded = load_cluster_config()
        self.assertEqual(seeded["cluster_owner"], "owner-pc")
        self.assertEqual(seeded["admins"], ["owner-pc"])
        self.assertFalse(mc_cli.has_cluster_perm(seeded, "can_host", "member-pc"))

        # Original owner-pc CAN transfer ownership to admin-pc (and stale member_permissions for admin-pc are cleared)
        o_cfg = load_cluster_config()
        o_cfg["node_id"] = "owner-pc"
        o_cfg["cluster_owner"] = "owner-pc"
        o_cfg["admins"] = ["owner-pc", "admin-pc"]
        o_cfg["member_permissions"] = {"admin-pc": {"can_cleanup": False}}
        o_cfg["peers"] = {
            "admin-pc": {"name": "AdminFriend", "endpoints": ["100.64.0.2:7842"]},
            "member-pc": {"name": "MemberFriend", "endpoints": ["100.64.0.3:7842"]},
        }
        save_cluster_config(o_cfg)
        with mock.patch("utils.cli_pairing._post_to_peers_parallel", return_value=[]):
            self.assertEqual(mc_cli.main(["owner", "transfer", "admin-pc"]), 0)
        after = load_cluster_config()
        self.assertEqual(after["cluster_owner"], "admin-pc")
        self.assertIn("admin-pc", after["admins"])
        self.assertNotIn("admin-pc", after["member_permissions"])
        # Old owner-pc can no longer transfer ownership or view owner-only history
        self.assertEqual(mc_cli.main(["owner", "transfer", "owner-pc"]), 1)
        self.assertEqual(mc_cli.main(["history"]), 1)

        # New owner (admin-pc) CAN view cluster & cloud history
        a_cfg = load_cluster_config()
        a_cfg["node_id"] = "admin-pc"
        save_cluster_config(a_cfg)
        fake_cloud = {
            "owner_id": "admin-pc",
            "mc_state": "stopped",
            "sync_state": "synced",
            "epoch": 5,
            "history": [{"at": "2027-01-01T12:00:00Z", "event": "owner_transferred", "epoch": 5, "owner_id": "admin-pc", "detail": "from=owner-pc to=admin-pc"}],
        }
        with mock.patch.object(mc_cli, "cloud_configured", return_value=True), \
             mock.patch.object(mc_cli, "fetch_cloud_state", return_value=(True, "OK", fake_cloud)), \
             mock.patch("builtins.print") as m_hist_print:
            self.assertEqual(mc_cli.main(["history", "--limit", "10"]), 0)
        hist_out = "\n".join(" ".join(str(a) for a in c.args) for c in m_hist_print.call_args_list)
        self.assertIn("CLUSTER HISTORY", hist_out)
        self.assertIn("owner_transferred", hist_out)

    def test_peer_api_admins_sync_and_rotate_secret_authorization(self):
        from utils.cluster_api import handle_cluster_post
        from utils.cluster_state import load_cluster_config, save_cluster_config, sign_cluster_headers

        cfg = load_cluster_config()
        cfg.update({
            "enabled": True,
            "node_id": "host-a",
            "cluster_secret": "a" * 48,
            "admins": ["host-a"],
            "peers": {"host-b": {"name": "B", "endpoints": ["100.64.0.2:7842"]}},
            "server_dir": str(self.srv),
        })
        save_cluster_config(cfg)

        # Non-admin host-b tries /v1/cluster/admins-sync -> 403
        b_sync = json.dumps({"admins": ["host-a", "host-b"]}).encode("utf-8")
        h_forbid = _make_handler(
            "POST",
            "/v1/cluster/admins-sync",
            b_sync,
            headers=sign_cluster_headers(cfg["cluster_secret"], "POST", "/v1/cluster/admins-sync", b_sync, sender_id="host-b"),
        )
        handle_cluster_post(h_forbid, "/v1/cluster/admins-sync", self.srv)
        self.assertEqual(h_forbid._status, 403)

        # Non-admin host-b tries /v1/cluster/rotate-secret -> 403
        b_rot = json.dumps({"new_secret": "b" * 48}).encode("utf-8")
        h_rot_forbid = _make_handler(
            "POST",
            "/v1/cluster/rotate-secret",
            b_rot,
            headers=sign_cluster_headers(cfg["cluster_secret"], "POST", "/v1/cluster/rotate-secret", b_rot, sender_id="host-b"),
        )
        handle_cluster_post(h_rot_forbid, "/v1/cluster/rotate-secret", self.srv)
        self.assertEqual(h_rot_forbid._status, 403)

        # Admin host-a sends empty admins -> 400
        b_empty = json.dumps({"admins": []}).encode("utf-8")
        h_empty = _make_handler(
            "POST",
            "/v1/cluster/admins-sync",
            b_empty,
            headers=sign_cluster_headers(cfg["cluster_secret"], "POST", "/v1/cluster/admins-sync", b_empty, sender_id="host-a"),
        )
        handle_cluster_post(h_empty, "/v1/cluster/admins-sync", self.srv)
        self.assertEqual(h_empty._status, 400)

        # Admin host-a promotes host-b -> 200
        h_ok = _make_handler(
            "POST",
            "/v1/cluster/admins-sync",
            b_sync,
            headers=sign_cluster_headers(cfg["cluster_secret"], "POST", "/v1/cluster/admins-sync", b_sync, sender_id="host-a"),
        )
        handle_cluster_post(h_ok, "/v1/cluster/admins-sync", self.srv)
        self.assertEqual(h_ok._status, 200)
        self.assertEqual(load_cluster_config()["admins"], ["host-a", "host-b"])

    def test_ed25519_prevents_sender_spoofing_on_peer_api_and_worker(self):
        from utils import ed25519
        from utils.cluster_api import handle_cluster_post
        from utils.cluster_state import (
            load_cluster_config,
            save_cluster_config,
            sign_cluster_headers,
            sign_worker_headers,
        )

        # 1. RFC 8032 test vector #1 check
        sk_rfc = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        pk_rfc = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig_rfc = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        self.assertEqual(ed25519.public_key_from_seed(sk_rfc), pk_rfc)
        self.assertEqual(ed25519.sign(sk_rfc, b""), sig_rfc)
        self.assertTrue(ed25519.verify(pk_rfc, b"", sig_rfc))

        # 2. Peer API: attacker 'sam' knows shared cluster_secret and spoofs sender='alex'
        sk_alex, pk_alex = ed25519.generate_keypair()
        sk_sam, pk_sam = ed25519.generate_keypair()
        pk_alex_b64 = ed25519.b64u_encode(pk_alex)
        pk_sam_b64 = ed25519.b64u_encode(pk_sam)
        shared_secret = "k" * 48

        cfg = load_cluster_config()
        cfg.update({
            "enabled": True,
            "node_id": "bob",
            "cluster_secret": shared_secret,
            "cluster_owner": "alex",
            "admins": ["alex"],
            "peers": {
                "alex": {"name": "Alex", "endpoints": ["100.64.0.1:7842"], "public_key": pk_alex_b64},
                "sam": {"name": "Sam", "endpoints": ["100.64.0.2:7842"], "public_key": pk_sam_b64},
            },
            "server_dir": str(self.srv),
        })
        save_cluster_config(cfg)

        b_takeover = json.dumps({"new_owner": "sam"}).encode("utf-8")
        # 2a. Spoofed sender='alex' with HMAC only (no Ed25519 sig) -> 403
        h_nosig = _make_handler(
            "POST",
            "/v1/cluster/owner-transfer",
            b_takeover,
            headers=sign_cluster_headers(shared_secret, "POST", "/v1/cluster/owner-transfer", b_takeover, sender_id="alex"),
        )
        handle_cluster_post(h_nosig, "/v1/cluster/owner-transfer", self.srv)
        self.assertEqual(h_nosig._status, 403)
        self.assertEqual(load_cluster_config()["cluster_owner"], "alex")

        # 2b. Spoofed sender='alex' signed with Sam's private key -> 403
        h_samsig = _make_handler(
            "POST",
            "/v1/cluster/owner-transfer",
            b_takeover,
            headers=sign_cluster_headers(
                shared_secret,
                "POST",
                "/v1/cluster/owner-transfer",
                b_takeover,
                sender_id="alex",
                ed25519_seed=sk_sam,
            ),
        )
        handle_cluster_post(h_samsig, "/v1/cluster/owner-transfer", self.srv)
        self.assertEqual(h_samsig._status, 403)
        self.assertEqual(load_cluster_config()["cluster_owner"], "alex")

        # 2c. Spoofed rotate-secret / admins-sync / perms-sync -> 403
        b_perms = json.dumps({"target_id": "sam", "permissions": {"can_invite": True}}).encode("utf-8")
        h_perms_spoof = _make_handler(
            "POST",
            "/v1/cluster/perms-sync",
            b_perms,
            headers=sign_cluster_headers(shared_secret, "POST", "/v1/cluster/perms-sync", b_perms, sender_id="alex", ed25519_seed=sk_sam),
        )
        handle_cluster_post(h_perms_spoof, "/v1/cluster/perms-sync", self.srv)
        self.assertEqual(h_perms_spoof._status, 403)

        # 2d. Real Alex signature succeeds -> 200
        h_real_alex = _make_handler(
            "POST",
            "/v1/cluster/owner-transfer",
            b_takeover,
            headers=sign_cluster_headers(
                shared_secret,
                "POST",
                "/v1/cluster/owner-transfer",
                b_takeover,
                sender_id="alex",
                ed25519_seed=sk_alex,
            ),
        )
        handle_cluster_post(h_real_alex, "/v1/cluster/owner-transfer", self.srv)
        self.assertEqual(h_real_alex._status, 200)
        self.assertEqual(load_cluster_config()["cluster_owner"], "sam")

        # 3. Cloudflare Worker DO: Ed25519 prevents requester_id spoofing
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")

        b_reg_alex = json.dumps({"node_id": "alex", "node_name": "Alex", "admins": ["alex"], "cluster_owner": "alex", "public_key": pk_alex_b64}).encode("utf-8")
        hdr_reg_alex = sign_worker_headers("alex", "register-peer", b_reg_alex, ed25519_seed=sk_alex)

        b_reg_sam = json.dumps({"node_id": "sam", "node_name": "Sam", "public_key": pk_sam_b64}).encode("utf-8")
        hdr_reg_sam = sign_worker_headers("sam", "register-peer", b_reg_sam, ed25519_seed=sk_sam)

        b_do_take = json.dumps({"requester_id": "alex", "new_owner": "sam"}).encode("utf-8")
        hdr_do_spoof_sig = sign_worker_headers("alex", "transfer-owner", b_do_take, ed25519_seed=sk_sam)
        hdr_do_sam_id = sign_worker_headers("sam", "transfer-owner", b_do_take, ed25519_seed=sk_sam)
        hdr_do_real_alex = sign_worker_headers("alex", "transfer-owner", b_do_take, ed25519_seed=sk_alex)

        test_cases = json.dumps({
            "b_reg_alex": b_reg_alex.decode("utf-8"),
            "hdr_reg_alex": hdr_reg_alex,
            "b_reg_sam": b_reg_sam.decode("utf-8"),
            "hdr_reg_sam": hdr_reg_sam,
            "b_do_take": b_do_take.decode("utf-8"),
            "hdr_do_spoof_sig": hdr_do_spoof_sig,
            "hdr_do_sam_id": hdr_do_sam_id,
            "hdr_do_real_alex": hdr_do_real_alex,
        })
        js = f"""
import {{ readFileSync }} from "node:fs";
const tc = {test_cases};
const src = readFileSync("cloudflare_worker/worker.js", "utf8");
const patched = src.replace(/^import\\s+.*from\\s+["']cloudflare:workers["'];\\s*$/m, "class DurableObject {{ constructor(ctx, env) {{ this.ctx = ctx; this.env = env; }} }}");
const modUrl = "data:text/javascript;base64," + Buffer.from(patched, "utf8").toString("base64");
const {{ ClusterLockDO }} = await import(modUrl);
let saved = null;
const seen = new Map();
const fakeCtx = {{
  blockConcurrencyWhile: (fn) => fn(),
  storage: {{
    sql: {{
      exec: (sql, ...args) => {{
        if (sql.startsWith("SELECT payload")) return {{ toArray: () => saved ? [{{ payload: saved }}] : [] }};
        if (sql.startsWith("INSERT OR REPLACE INTO cluster_state")) saved = args[0];
        if (sql.startsWith("SELECT 1 FROM seen_nonces")) return {{ toArray: () => seen.has(args[0]) ? [{{ 1: 1 }}] : [] }};
        if (sql.startsWith("INSERT INTO seen_nonces")) seen.set(args[0], args[1]);
        return {{ toArray: () => [] }};
      }}
    }}
  }}
}};
const doObj = new ClusterLockDO(fakeCtx, {{}});
async function postRaw(action, rawBody, hdrs = {{}}) {{
  const r = await doObj.fetch(new Request("https://do.internal/c1/" + action, {{ method: "POST", body: rawBody, headers: hdrs }}));
  return {{ status: r.status, data: await r.json() }};
}}
let r = await postRaw("register-peer", tc.b_reg_alex, tc.hdr_reg_alex);
if (r.status !== 200 || !r.data.state.public_keys.alex) throw new Error("reg alex failed: " + JSON.stringify(r));
r = await postRaw("register-peer", tc.b_reg_sam, tc.hdr_reg_sam);
if (r.status !== 200 || !r.data.state.public_keys.sam) throw new Error("reg sam failed: " + JSON.stringify(r));
// Spoofing alex without Ed25519 signature -> 403
r = await postRaw("transfer-owner", tc.b_do_take, {{}});
if (r.status !== 403) throw new Error("expected 403 unsigned spoof got " + r.status);
// Spoofing alex with sam's key -> 403
r = await postRaw("transfer-owner", tc.b_do_take, tc.hdr_do_spoof_sig);
if (r.status !== 403) throw new Error("expected 403 spoofed sig got " + r.status);
// Header node_id sam != requester_id alex -> 403
r = await postRaw("transfer-owner", tc.b_do_take, tc.hdr_do_sam_id);
if (r.status !== 403) throw new Error("expected 403 mismatched node id got " + r.status);
// Cannot replace alex's pinned pubkey via register-peer -> 403
r = await postRaw("register-peer", JSON.stringify({{ node_id: "alex", public_key: "{pk_sam_b64}" }}), tc.hdr_reg_sam);
if (r.status !== 403) throw new Error("expected 403 key overwrite got " + r.status);
// Genuine alex Ed25519 signature -> 200
r = await postRaw("transfer-owner", tc.b_do_take, tc.hdr_do_real_alex);
if (r.status !== 200 || r.data.state.cluster_owner !== "sam") throw new Error("expected 200 real alex got " + JSON.stringify(r));
// Replay same alex Ed25519 nonce -> 403
r = await postRaw("transfer-owner", tc.b_do_take, tc.hdr_do_real_alex);
if (r.status !== 403) throw new Error("expected 403 replay got " + r.status);
console.log("OK");
"""
        res = subprocess.run([node, "--input-type=module", "-e", js], cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

    def test_worker_do_admin_enforcement(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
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
async function post(path, body) {
  const r = await doObj.fetch(new Request("https://do.internal/c1" + path, { method: "POST", body: JSON.stringify(body) }));
  return { status: r.status, data: await r.json() };
}
// 1. Register host-a with admins=["host-a"]
let r = await post("/register-peer", { node_id: "host-a", name: "A", admins: ["host-a"] });
if (r.status !== 200 || JSON.stringify(r.data.state.admins) !== '["host-a"]') throw new Error("reg a failed");
// 2. Register host-b and host-c
await post("/register-peer", { node_id: "host-b", name: "B" });
await post("/register-peer", { node_id: "host-c", name: "C" });
// 3. Non-admin host-b cannot set-admins (403)
r = await post("/set-admins", { requester_id: "host-b", admins: ["host-a", "host-b"] });
if (r.status !== 403) throw new Error("expected 403 set-admins got " + r.status);
// 4. Non-admin host-b cannot remove host-c (403)
r = await post("/remove-peer", { requester_id: "host-b", node_id: "host-c" });
if (r.status !== 403) throw new Error("expected 403 remove-peer got " + r.status);
// 5. Non-admin host-b CAN remove itself (leave -> 200)
r = await post("/remove-peer", { requester_id: "host-b", node_id: "host-b" });
if (r.status !== 200) throw new Error("expected 200 self-leave got " + r.status);
// 6. Admin host-a cannot set empty admins (400)
r = await post("/set-admins", { requester_id: "host-a", admins: [] });
if (r.status !== 400) throw new Error("expected 400 empty admins got " + r.status);
// 7. Admin host-a can promote host-c (200)
r = await post("/set-admins", { requester_id: "host-a", admins: ["host-a", "host-c"] });
if (r.status !== 200 || JSON.stringify(r.data.state.admins) !== '["host-a","host-c"]') throw new Error("promote failed");
// 8. Non-admin host-b cannot recover ownership on Worker DO (403)
r = await post("/recover", { requester_id: "host-b", confirm_peer_offline: true });
if (r.status !== 403) throw new Error("expected 403 recover got " + r.status);
// 9. Admin host-a can recover ownership on Worker DO (200)
r = await post("/recover", { requester_id: "host-a", confirm_peer_offline: true });
if (r.status !== 200) throw new Error("expected 200 admin recover got " + r.status);
// 10. Non-owner admin host-c cannot set-admins or transfer-owner (403), CAN set-permissions on non-admin
r = await post("/register-peer", { node_id: "host-d", name: "D" });
r = await post("/set-admins", { requester_id: "host-c", admins: ["host-a", "host-c", "host-d"] });
if (r.status !== 403) throw new Error("expected 403 non-owner set-admins got " + r.status);
r = await post("/transfer-owner", { requester_id: "host-c", new_owner: "host-c" });
if (r.status !== 403) throw new Error("expected 403 non-owner transfer-owner got " + r.status);
r = await post("/set-permissions", { requester_id: "host-c", target_id: "host-d", permissions: { can_recover: true } });
if (r.status !== 200 || r.data.state.member_permissions["host-d"].can_recover !== true) throw new Error("admin set-permissions failed");
// 11. host-d with can_recover=true CAN recover (200)
r = await post("/recover", { requester_id: "host-d", confirm_peer_offline: true });
if (r.status !== 200) throw new Error("expected 200 perm recover got " + r.status);
// 12. Owner host-a CAN restrict admin host-c's can_recover=false -> host-c recover gets 403
r = await post("/set-permissions", { requester_id: "host-a", target_id: "host-c", permissions: { can_recover: false } });
if (r.status !== 200) throw new Error("owner restrict admin failed " + r.status);
r = await post("/recover", { requester_id: "host-c", confirm_peer_offline: true });
if (r.status !== 403) throw new Error("expected 403 restricted admin recover got " + r.status);
// 13. Non-owner admin host-c CANNOT modify another admin host-e's permissions (403)
await post("/register-peer", { node_id: "host-e", name: "E" });
await post("/set-admins", { requester_id: "host-a", admins: ["host-a", "host-c", "host-e"] });
r = await post("/set-permissions", { requester_id: "host-c", target_id: "host-e", permissions: { can_recover: false } });
if (r.status !== 403) throw new Error("expected 403 admin-vs-admin set-permissions got " + r.status);
// 14. Non-admin host-d CANNOT control non-admin host-b or self, and anonymous remove-peer fails (403)
r = await post("/set-permissions", { requester_id: "host-d", target_id: "host-b", permissions: { can_host: false } });
if (r.status !== 403) throw new Error("expected 403 non-admin vs non-admin got " + r.status);
r = await post("/set-permissions", { requester_id: "host-d", target_id: "host-d", permissions: { can_invite: true } });
if (r.status !== 403) throw new Error("expected 403 non-admin self-escalate got " + r.status);
r = await post("/remove-peer", { node_id: "host-b" });
if (r.status !== 403) throw new Error("expected 403 empty requester remove-peer got " + r.status);
// 15. Owner host-a CAN transfer ownership to host-c (200)
r = await post("/transfer-owner", { requester_id: "host-a", new_owner: "host-c" });
if (r.status !== 200 || r.data.state.cluster_owner !== "host-c") throw new Error("owner transfer failed");
console.log("OK");
"""
        res = subprocess.run([node, "--input-type=module", "-e", js], cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

    def test_tui_hides_admin_tab_for_non_admin_and_shows_for_admin(self):
        from utils import cli_lifecycle
        from utils.cluster_state import load_cluster_config, save_cluster_config

        cfg = load_cluster_config()
        cfg.update({
            "enabled": True,
            "node_id": "friend-linux",
            "admins": ["creator-linux"],
            "server_dir": str(self.srv),
        })
        save_cluster_config(cfg)

        seen_tools_keys: list[list[str]] = []
        seen_adv_keys: list[list[str]] = []

        def fake_prompt(title, opts, **kwargs):
            keys = [k for k, _, _ in opts]
            if "CLUSTER & TOOLS" in title:
                seen_tools_keys.append(keys)
                if len(seen_tools_keys) == 1:
                    return "host_tools"
                return "__back__"
            if "HOST & MEMBER TOOLS" in title or "ADVANCED & ADMIN" in title:
                seen_adv_keys.append(keys)
                return "__back__"
            return "__back__"

        with mock.patch("mc_cli.prompt_menu_tui", side_effect=fake_prompt):
            cli_lifecycle._menu_run_tools(cfg, nav_state={})

        self.assertNotIn("advanced", seen_tools_keys[0])
        self.assertNotIn("cleanup", seen_tools_keys[0])
        self.assertNotIn("recover", seen_tools_keys[0])
        self.assertIn("host_tools", seen_tools_keys[0])
        self.assertNotIn("invite", seen_adv_keys[0])
        self.assertNotIn("manage_admins", seen_adv_keys[0])
        self.assertNotIn("kick_peer", seen_adv_keys[0])
        self.assertNotIn("rotate_secret", seen_adv_keys[0])
        self.assertIn("leave", seen_adv_keys[0])

        # Now test as admin
        cfg["node_id"] = "creator-linux"
        save_cluster_config(cfg)
        seen_tools_keys.clear()
        seen_adv_keys.clear()

        def fake_prompt_admin(title, opts, **kwargs):
            keys = [k for k, _, _ in opts]
            if "CLUSTER & TOOLS" in title:
                seen_tools_keys.append(keys)
                if len(seen_tools_keys) == 1:
                    return "advanced"
                return "__back__"
            if "ADVANCED & ADMIN" in title:
                seen_adv_keys.append(keys)
                return "__back__"
            return "__back__"

        with mock.patch("mc_cli.prompt_menu_tui", side_effect=fake_prompt_admin):
            cli_lifecycle._menu_run_tools(cfg, nav_state={})

        self.assertIn("advanced", seen_tools_keys[0])
        self.assertIn("cleanup", seen_tools_keys[0])
        self.assertIn("recover", seen_tools_keys[0])
        self.assertIn("manage_admins", seen_adv_keys[0])
        self.assertIn("invite", seen_adv_keys[0])
        self.assertIn("kick_peer", seen_adv_keys[0])
        self.assertIn("rotate_secret", seen_adv_keys[0])

        # Owner TUI manage_perms toggles cleanly with header status without crash
        cfg_own = load_cluster_config()
        cfg_own.update({
            "enabled": True,
            "node_id": "owner-a",
            "cluster_owner": "owner-a",
            "admins": ["owner-a"],
            "peers": {"friend-b": {"name": "FriendB", "endpoints": ["100.64.0.2:7842"]}},
            "server_dir": str(self.srv),
        })
        save_cluster_config(cfg_own)
        seq = iter(["manage_perms", "friend-b", "can_invite", "__back__", "__back__"])
        seen_headers: list[list[str]] = []

        def fake_perms_prompt(title, opts, **kwargs):
            if kwargs.get("header_fn"):
                seen_headers.append(kwargs["header_fn"]())
            return next(seq)

        with mock.patch("mc_cli.prompt_menu_tui", side_effect=fake_perms_prompt), \
             mock.patch("utils.cli_pairing._post_to_peers_parallel", return_value=[]):
            cli_lifecycle._menu_run_advanced(cfg_own, nav_state={})
        self.assertTrue(any("Saved: can_invite = ON" in " ".join(h) for h in seen_headers))
        self.assertTrue(load_cluster_config()["member_permissions"]["friend-b"]["can_invite"])


if __name__ == "__main__":
    unittest.main()
