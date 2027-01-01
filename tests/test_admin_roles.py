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
        from utils.cluster_state import is_cluster_admin, normalize_admins_list

        self.assertEqual(normalize_admins_list([" a ", "", "a", "b"]), ["a", "b"])
        self.assertEqual(normalize_admins_list("not-a-list"), [])

        # Disabled cluster -> everyone is admin
        self.assertTrue(is_cluster_admin({"enabled": False, "node_id": "x", "admins": ["y"]}))
        # Legacy enabled cluster with no admins -> backward-compatible True
        self.assertTrue(is_cluster_admin({"enabled": True, "node_id": "x", "admins": []}))
        # Enforced cluster with admins
        cfg = {"enabled": True, "node_id": "host-b", "admins": ["host-a"]}
        self.assertFalse(is_cluster_admin(cfg))
        self.assertTrue(is_cluster_admin(cfg, "host-a"))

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


if __name__ == "__main__":
    unittest.main()
