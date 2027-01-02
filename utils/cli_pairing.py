"""Pairing, peer management, kick/secret rotation, and cluster leave commands."""
from __future__ import annotations

import base64
import concurrent.futures
import getpass
import ipaddress
import json
import os
import socket
import sys
from pathlib import Path
from typing import Any


def _cli():
    mod = sys.modules.get("mc_cli")
    if mod is None:
        import mc_cli as mod  # pragma: no cover
    return mod


def _detect_local_endpoints(port: int) -> list[str]:
    eps: list[str] = []
    if os.environ.get("MC_PAIR_SKIP_AUTO_IP", "") == "1":
        return eps
    c = _cli()
    ts = c.collect_tailscale_info()
    if ts.get("ipv4") and f"{ts['ipv4']}:{port}" not in eps:
        eps.append(f"{ts['ipv4']}:{port}")
    lan = c.get_lan_ipv4()
    if lan and lan != "127.0.0.1" and f"{lan}:{port}" not in eps:
        eps.append(f"{lan}:{port}")
    return eps


def _format_endpoint(raw_host_or_ep: str, port: int) -> str:
    raw = str(raw_host_or_ep or "").strip()
    if not raw:
        return ""
    if raw.startswith("["):
        if "]:" in raw:
            return raw
        return f"{raw}:{port}"
    try:
        ip_obj = ipaddress.ip_address(raw)
        if ip_obj.version == 6:
            return f"[{raw}]:{port}"
        return f"{raw}:{port}"
    except ValueError:
        pass
    if ":" in raw:
        return raw
    return f"{raw}:{port}"


def _is_protected_smp_root(cand_path: Path) -> bool:
    try:
        cand_real = Path(os.path.realpath(cand_path.expanduser()))
    except OSError:
        return True
    anchor = Path(cand_real.anchor) if cand_real.anchor else Path("/")
    if cand_real == anchor or len(cand_real.parts) <= 2:
        return True
    home_real = Path(os.path.realpath(Path.home()))
    if cand_real == home_real or cand_real == home_real.parent:
        return True
    if cand_real.parent == home_real and cand_real.name.lower() in {
        "desktop", "documents", "downloads", "pictures", "videos", "music", "public", "templates", "games",
    }:
        return True
    return False


def cmd_pair_init(cfg: dict[str, Any], args) -> int:
    c = _cli()
    default_user = getpass.getuser() or socket.gethostname()
    raw_my_id_arg = getattr(args, "my_id", "")
    if raw_my_id_arg and not str(raw_my_id_arg).strip():
        print("[FAIL] Invalid --my-id: host ID cannot be blank/whitespace.", file=sys.stderr)
        return 1
    my_name = str(args.my_name or "").strip() or cfg.get("node_name") or default_user
    my_id = str(raw_my_id_arg or "").strip() or cfg.get("node_id") or c.generate_default_node_id(my_name)
    port = int(args.port or cfg.get("agent_port") or 7842)
    reset_mode = bool(getattr(args, "reset", False))
    secret = c.generate_cluster_secret() if reset_mode else (cfg.get("cluster_secret") or c.generate_cluster_secret())
    already_enabled = bool(cfg.get("enabled"))
    if already_enabled and reset_mode:
        if sys.stdin.isatty() and not bool(getattr(args, "non_interactive", False)):
            try:
                ans = input(
                    f"WARNING: Reset cluster '{cfg.get('cluster_id')}' and remove all {len(cfg.get('peers') or {})} peer(s) "
                    "from this host? [y/N]: "
                ).strip().lower()
            except EOFError:
                ans = ""
            if ans not in ("y", "yes"):
                print("Cancelled.")
                return 130
        append_mode = False
    elif already_enabled:
        # Preserve existing cluster peers & active owner by default when already paired.
        append_mode = True
    else:
        append_mode = bool(getattr(args, "append", False) or getattr(args, "invite", False))
    universal_invite = bool(getattr(args, "invite", False)) or (
        not args.peer_id and not args.peer_name and not args.peer_ip
    )

    my_endpoints: list[str] = []
    if args.my_ip:
        my_endpoints.append(f"{args.my_ip}:{port}")
    for ep in c._detect_local_endpoints(port):
        if ep not in my_endpoints:
            my_endpoints.append(ep)

    existing_peers = dict(cfg.get("peers") or {}) if (append_mode and isinstance(cfg.get("peers"), dict)) else {}

    peer_id = ""
    peer_name = ""
    peer_endpoints: list[str] = []
    if not universal_invite:
        peer_name = args.peer_name or args.peer_id or "peer"
        peer_id = args.peer_id or f"{peer_name.lower()}-peer"
        if args.peer_ip:
            peer_endpoints.append(f"{args.peer_ip}:{port}")
        if peer_id != my_id:
            local_revoked = {str(x).strip() for x in (cfg.get("revoked_peers") or []) if str(x).strip()}
            if append_mode and peer_id in local_revoked:
                print(f"[FAIL] Peer '{peer_id}' is revoked from this cluster. Cannot re-add via pair-init.", file=sys.stderr)
                return 1
            prev_p = existing_peers.get(peer_id) if isinstance(existing_peers.get(peer_id), dict) else {}
            merged_p_eps = list(peer_endpoints)
            for old_ep in prev_p.get("endpoints") or []:
                if old_ep not in merged_p_eps:
                    merged_p_eps.append(old_ep)
            new_peer_entry: dict[str, Any] = {
                "name": str(args.peer_name or prev_p.get("name") or peer_id).strip(),
                "endpoints": merged_p_eps,
                "tailscale_ip": args.peer_ip or prev_p.get("tailscale_ip", ""),
                "port": port,
            }
            if prev_p.get("public_key"):
                new_peer_entry["public_key"] = prev_p["public_key"]
            if prev_p.get("os"):
                new_peer_entry["os"] = prev_p["os"]
            existing_peers[peer_id] = new_peer_entry

    if cfg.get("enabled") and reset_mode and not c.is_cluster_owner(cfg):
        print("[FAIL] Only the Cluster Owner can reset the cluster.", file=sys.stderr)
        return 1
    if cfg.get("enabled") and not c.has_cluster_perm(cfg, "can_invite"):
        print("[FAIL] Invite permission required to generate cluster invites.", file=sys.stderr)
        return 1

    cfg["enabled"] = True
    cfg["node_id"] = my_id
    cfg["node_name"] = my_name
    cfg["agent_port"] = port
    cfg["cluster_secret"] = secret
    _, _, my_pub = c.ensure_node_keypair()
    cfg["public_key"] = my_pub
    cfg["peers"] = existing_peers
    cur_admins = c.normalize_admins_list(cfg.get("admins"))
    cur_owner = str(cfg.get("cluster_owner") or "").strip()
    if not append_mode:
        cfg["cluster_owner"] = my_id
        cfg["admins"] = [my_id]
        cfg["member_permissions"] = {}
        cfg["signed_policy"] = {}
    else:
        if not cur_admins:
            cfg["admins"] = [my_id]
        if not cur_owner:
            cfg["cluster_owner"] = str(cfg["admins"][0]).strip() if cfg["admins"] else my_id
    if args.coordinator_url is not None:
        cfg["coordinator_url"] = args.coordinator_url
    my_seed, _, my_pub = c.ensure_node_keypair()
    cfg["public_key"] = my_pub
    c.save_cluster_config(cfg)

    own = c.load_ownership(cfg)
    if not append_mode:
        own["owner_id"] = my_id
        own["owner_name"] = my_name
        own["transfer_state"] = "idle"
        c.save_ownership(own)

    c.ensure_local_agent(cfg)

    revoked_set = {str(x).strip() for x in (cfg.get("revoked_peers") or []) if str(x).strip()}
    if c.cloud_configured(cfg):
        ok_cs, msg_cs, cs_data = c.fetch_cloud_state(cfg)
        if ok_cs and isinstance(cs_data, dict):
            revoked_set.update(str(x).strip() for x in (cs_data.get("revoked_peers") or []) if str(x).strip())
        else:
            print(f"[WARN] Could not fetch Cloud state before registering peers: {msg_cs}", file=sys.stderr)
        revoked_set.update(str(x).strip() for x in (c.load_cluster_config().get("revoked_peers") or []) if str(x).strip())
        ok_self_reg, msg_self_reg, _ = c.register_cloud_peer(cfg, node_id=my_id, node_name=my_name, endpoints=my_endpoints, port=port, os_name=cfg.get("os", ""))
        if not ok_self_reg:
            print(f"[WARN] Failed registering this host on Cloud coordinator: {msg_self_reg}", file=sys.stderr)
        if ok_cs:
            for pid, pinfo in existing_peers.items():
                if pid in revoked_set:
                    continue
                if isinstance(pinfo, dict) and pinfo.get("endpoints"):
                    ok_pr, msg_pr, _ = c.register_cloud_peer(
                        cfg,
                        node_id=pid,
                        node_name=str(pinfo.get("name") or pid),
                        endpoints=list(pinfo.get("endpoints") or []),
                        port=int(pinfo.get("port") or port),
                        os_name=str(pinfo.get("os") or ""),
                    )
                    if not ok_pr:
                        print(f"[WARN] Failed registering peer '{pid}' on Cloud coordinator: {msg_pr}", file=sys.stderr)
        if reset_mode:
            print("[WARN] Cluster reset generated a new cluster_secret. Update Worker CLUSTER_SECRET before inviting friends.")

    all_peers = {pid: pinfo for pid, pinfo in existing_peers.items() if pid not in revoked_set}
    all_peers[my_id] = {
        "node_id": my_id,
        "name": my_name,
        "endpoints": my_endpoints,
        "port": port,
        "os": cfg.get("os", ""),
        "public_key": my_pub,
    }

    is_presign = c.is_presign_mode(cfg)
    if not is_presign and c.cloud_configured(cfg) and str(cfg.get("cloud_auth_mode") or "").strip().lower() != "legacy":
        ok_cap, _, caps = c.fetch_cloud_capabilities(cfg)
        if ok_cap and caps.get("cloud_presign"):
            is_presign = True

    token_payload: dict[str, Any] = {
        "v": 3 if is_presign else 2,
        "cluster_id": cfg["cluster_id"],
        "cluster_secret": secret,
        "coordinator_url": cfg.get("coordinator_url", ""),
        "cloud_coordinator_url": cfg.get("cloud_coordinator_url", ""),
        "cloud_auth_mode": "presign" if is_presign else ("legacy" if c.cloud_configured(cfg) else ""),
        "cloud_storage_type": ("presign" if is_presign and not cfg.get("cloud_storage_type") else cfg.get("cloud_storage_type", "")),
        "cloud_prefix": "" if is_presign else cfg.get("cloud_prefix", ""),
        "default_allow_console": bool(cfg.get("invite_allow_console", False)),
        "server_jar": cfg.get("server_jar", ""),
        "mc_port": int(cfg.get("mc_port") or 25565),
        "voicechat_port": (0 if str(cfg.get("voicechat_port")) == "0" else int(cfg.get("voicechat_port") or 24454)),
        "duckdns_domain": "" if is_presign else str(cfg.get("duckdns_domain") or ""),
        "duckdns_token": "" if is_presign else str(cfg.get("duckdns_token") or ""),
        "initial_owner_id": own.get("owner_id") or my_id,
        "initial_owner_name": own.get("owner_name") or my_name,
        "epoch": int(own.get("epoch") or 1),
        "cluster_owner": c.effective_cluster_owner(cfg) or my_id,
        "admins": c.normalize_admins_list(cfg.get("admins")) or [my_id],
        "member_permissions": c.normalize_member_permissions(cfg.get("member_permissions")),
        "peer": {
            "node_id": my_id,
            "name": my_name,
            "endpoints": my_endpoints,
            "port": port,
            "public_key": my_pub,
        },
        "all_peers": all_peers,
        "target": {} if universal_invite else {
            "node_id": peer_id,
            "name": peer_name,
            "endpoints": peer_endpoints,
            "port": port,
        },
    }
    if not is_presign and c.cloud_configured(cfg):
        token_payload["cloud_blob_sas_url"] = cfg.get("cloud_blob_sas_url", "")
        token_payload["cloud_s3_endpoint"] = cfg.get("cloud_s3_endpoint", "")
        token_payload["cloud_s3_bucket"] = cfg.get("cloud_s3_bucket", "")
        token_payload["cloud_s3_region"] = cfg.get("cloud_s3_region", "")
        token_payload["cloud_s3_access_key"] = cfg.get("cloud_s3_access_key", "")
        token_payload["cloud_s3_secret_key"] = cfg.get("cloud_s3_secret_key", "")
    from utils import ed25519
    token_payload["invite_grant"] = ed25519.sign_invite_grant(
        my_seed,
        cluster_id=str(cfg["cluster_id"]),
        issuer_id=my_id,
        target_node_id=("" if universal_invite else str(peer_id)),
    )
    b64 = base64.urlsafe_b64encode(json.dumps(token_payload, separators=(",", ":")).encode("utf-8")).decode("ascii")
    token = f"MCHOST-PAIR-v1:{b64}"

    print("\n========== MULTI-HOST PAIRING READY ==========")
    print(f"This Host:   {my_name} ({my_id})")
    if universal_invite:
        print(f"Invite Type: Single-use invite, expires in 24h ({len(all_peers)} known host(s); generate one per friend)")
    else:
        print(f"Added Peer:  {peer_name} ({peer_id}) | Single-use invite, expires in 24h | Total peers: {len(existing_peers)}")
    print(f"Endpoints:   {', '.join(my_endpoints) or 'None detected'}")
    print(f"Owner:       {own.get('owner_name') or my_name} (epoch {own['epoch']})")
    if is_presign:
        print("Cloud Auth:  Presigned (Worker-scoped <=300s; no storage secrets in invite)")
    elif c.cloud_configured(cfg):
        print("[WARN] Legacy cloud credential mode: invite token carries shared storage credentials.")
    print("\nRun this command on the friend's computer:\n")
    print(f'  mcserver pair-join "{token}"')
    print()
    return 0


def cmd_pair_join(cfg: dict[str, Any], args) -> int:
    c = _cli()
    raw = str(args.token or "").strip()
    if raw.startswith("MCHOST-PAIR-v1:"):
        raw = raw[len("MCHOST-PAIR-v1:"):]
    try:
        payload = json.loads(base64.urlsafe_b64decode(raw.encode("ascii")).decode("utf-8"))
    except Exception as e:
        print(f"[FAIL] Invalid pairing token: {e}", file=sys.stderr)
        return 1

    if not isinstance(payload, dict):
        print("[FAIL] Invalid pairing token.", file=sys.stderr)
        return 1

    if not str(payload.get("cluster_secret") or "").strip():
        print("[FAIL] Invalid pairing token: missing 'cluster_secret'.", file=sys.stderr)
        return 1
    if not str(payload.get("initial_owner_id") or "").strip():
        print("[FAIL] Invalid pairing token: missing 'initial_owner_id'.", file=sys.stderr)
        return 1

    target = payload.get("target") or {}
    target_id = str(target.get("node_id") or "").strip()
    peer = payload.get("peer") or {}
    token_peer_ids: set[str] = set()
    if isinstance(payload.get("all_peers"), dict):
        for pid_k in payload["all_peers"].keys():
            if str(pid_k).strip():
                token_peer_ids.add(str(pid_k).strip())
    if target_id:
        token_peer_ids.discard(target_id)
    if isinstance(peer, dict) and peer.get("node_id"):
        token_peer_ids.add(str(peer["node_id"]).strip())
    if payload.get("initial_owner_id"):
        token_peer_ids.add(str(payload["initial_owner_id"]).strip())

    raw_my_id_arg = getattr(args, "my_id", "")
    if raw_my_id_arg and not str(raw_my_id_arg).strip():
        print("[FAIL] Invalid --my-id: host ID cannot be blank/whitespace.", file=sys.stderr)
        return 1
    pre_candidate_id = str(str(raw_my_id_arg).strip() or target.get("node_id") or cfg["node_id"]).strip()
    if not pre_candidate_id:
        print("[FAIL] Invalid host ID: host ID cannot be empty.", file=sys.stderr)
        return 1
    if pre_candidate_id in token_peer_ids:
        print(
            f"[FAIL] Duplicate host ID '{pre_candidate_id}': another host in this cluster already uses '{pre_candidate_id}'. "
            f"Pass '--my-id <unique-id>' (e.g. --my-id {pre_candidate_id}-2) or change 'node_id'.",
            file=sys.stderr,
        )
        return 1

    token_cid = str(payload.get("cluster_id") or cfg["cluster_id"])
    existing_profs = c.list_server_profiles()
    from utils.cluster_state import cluster_config_path as _cfg_path_fn, cluster_ownership_path as _own_path_fn, get_base_state_dir as _base_dir_fn, get_cluster_state_dir as _state_dir_fn, _slugify_profile as _slug_prof_fn
    prev_env_prof = os.environ.get("MC_SERVER_PROFILE")
    prev_active_prof = c.get_active_profile_name()
    prev_cfg_snapshot = dict(cfg)
    prev_cfg_path = _cfg_path_fn()
    prev_own_path = _own_path_fn()
    prev_cfg_existed = prev_cfg_path.is_file()
    prev_own_existed = prev_own_path.is_file()
    prev_own_raw = prev_own_path.read_text(encoding="utf-8") if prev_own_existed else ""
    switched_profile = False
    new_prof_existed = False
    if (
        existing_profs
        and cfg.get("enabled")
        and str(cfg.get("cluster_id") or "")
        and str(cfg.get("cluster_id") or "") != token_cid
        and not os.environ.get("MC_SERVER_PROFILE", "").strip()
    ):
        c.migrate_legacy_root_profile()
        new_prof_existed = (_base_dir_fn() / "profiles" / _slug_prof_fn(token_cid)).exists()
        new_slug = c.set_active_profile_name(token_cid)
        os.environ["MC_SERVER_PROFILE"] = new_slug
        switched_profile = True
        old_name, old_id = cfg.get("node_name"), cfg.get("node_id")
        cfg = c.load_cluster_config()
        cfg["peers"] = {}
        cfg["profile_name"] = new_slug
        if not args.my_name and old_name:
            cfg["node_name"] = old_name
        if not args.my_id and old_id:
            cfg["node_id"] = old_id
        if not args.port:
            cfg["agent_port"] = c.allocate_next_agent_port()
        print(f"[INFO] Preserved existing server(s); joining '{token_cid}' as profile '{new_slug}' (agent port {cfg['agent_port']}).")

    target = payload.get("target") or {}
    peer = payload.get("peer") or {}
    port = int(args.port or target.get("port") or cfg.get("agent_port") or 7842)
    my_id = str(str(raw_my_id_arg).strip() or target.get("node_id") or cfg["node_id"]).strip()
    if my_id in token_peer_ids:
        print(
            f"[FAIL] Duplicate host ID '{my_id}': another host in this cluster already uses '{my_id}'. "
            f"Pass '--my-id <unique-id>' (e.g. --my-id {my_id}-2) or change 'node_id'.",
            file=sys.stderr,
        )
        return 1
    my_name = str(args.my_name or target.get("name") or cfg["node_name"]).strip()

    cfg["enabled"] = True
    cfg["cluster_id"] = token_cid
    if not cfg.get("profile_name"):
        cfg["profile_name"] = c.get_active_profile_name() or c._slugify_profile(token_cid)
    cfg["cluster_secret"] = payload["cluster_secret"]
    cfg["coordinator_url"] = payload.get("coordinator_url") or ""
    cfg["cloud_coordinator_url"] = payload.get("cloud_coordinator_url") or ""
    auth_mode_tok = str(payload.get("cloud_auth_mode") or "").strip().lower()
    cfg["cloud_auth_mode"] = auth_mode_tok
    cfg["cloud_storage_type"] = str(payload.get("cloud_storage_type") or "").strip().lower()
    if auth_mode_tok == "presign":
        cfg["cloud_blob_sas_url"] = ""
        cfg["cloud_s3_endpoint"] = ""
        cfg["cloud_s3_bucket"] = ""
        cfg["cloud_s3_region"] = ""
        cfg["cloud_s3_access_key"] = ""
        cfg["cloud_s3_secret_key"] = ""
        cfg["cloud_prefix"] = ""
    else:
        cfg["cloud_blob_sas_url"] = payload.get("cloud_blob_sas_url") or ""
        cfg["cloud_s3_endpoint"] = str(payload.get("cloud_s3_endpoint") or "").strip().rstrip("/")
        cfg["cloud_s3_bucket"] = str(payload.get("cloud_s3_bucket") or "").strip().strip("/")
        cfg["cloud_s3_region"] = str(payload.get("cloud_s3_region") or "").strip()
        cfg["cloud_s3_access_key"] = str(payload.get("cloud_s3_access_key") or "").strip()
        cfg["cloud_s3_secret_key"] = str(payload.get("cloud_s3_secret_key") or "").strip()
        cfg["cloud_prefix"] = str(payload.get("cloud_prefix") or "").strip("/")
    if payload.get("duckdns_domain") and payload.get("duckdns_token"):
        cfg["duckdns_domain"] = str(payload["duckdns_domain"]).strip().lower()
        cfg["duckdns_token"] = str(payload["duckdns_token"]).strip()
    cfg["node_id"] = my_id
    cfg["node_name"] = my_name
    cfg["agent_port"] = port
    if args.smp_root:
        root = Path(args.smp_root).expanduser()
        if _is_protected_smp_root(root):
            print(f"[FAIL] Refusing unsafe --smp-root folder: {root}", file=sys.stderr)
            return 1
        cfg["smp_root"] = str(root)
        cfg["server_dir"] = str(root / "server")
        cfg["backups_dir"] = str(root / "backups")
    else:
        prof_slug_check = str(cfg.get("profile_name") or c._slugify_profile(token_cid))
        conflict_default = c.find_conflicting_server_profile(
            cfg.get("server_dir", ""),
            cfg.get("smp_root", ""),
            exclude_profile=prof_slug_check,
        )
        cur_srv_norm = os.path.normcase(os.path.realpath(Path(str(cfg.get("server_dir") or "")).expanduser())) if cfg.get("server_dir") else ""
        default_srv_norm = os.path.normcase(os.path.realpath(c.default_smp_root() / "server"))
        if conflict_default or (len(existing_profs) >= 1 and cur_srv_norm == default_srv_norm):
            iso_root = c.suggest_unique_smp_root(token_cid, exclude_profile=prof_slug_check)
            cfg["smp_root"] = str(iso_root)
            cfg["server_dir"] = str(iso_root / "server")
            cfg["backups_dir"] = str(iso_root / "backups")
            print(f"[INFO] Assigned isolated server folder for '{prof_slug_check}': {iso_root}")

    prof_slug_pj = str(cfg.get("profile_name") or c._slugify_profile(token_cid))
    conflict_prof = c.find_conflicting_server_profile(
        cfg.get("server_dir", ""),
        cfg.get("smp_root", ""),
        exclude_profile=prof_slug_pj,
    )
    if conflict_prof:
        print(
            f"[FAIL] Server folder '{cfg['server_dir']}' is already used by profile '{conflict_prof}'. "
            f"Pass '--smp-root <unique-folder>' to isolate '{token_cid}'.",
            file=sys.stderr,
        )
        return 1
    if "default_allow_console" in payload:
        cfg["allow_console"] = bool(payload["default_allow_console"])
    if payload.get("server_jar"):
        cfg["server_jar"] = str(payload["server_jar"])
    if payload.get("mc_port") is not None:
        try:
            raw_mc_p = int(payload["mc_port"])
        except (TypeError, ValueError):
            print(f"[FAIL] Invalid mc_port in pairing token: {payload.get('mc_port')!r}", file=sys.stderr)
            return 1
        if not (1 <= raw_mc_p <= 65535):
            print(f"[FAIL] Out-of-range mc_port in pairing token: {raw_mc_p}", file=sys.stderr)
            return 1
        free_mc_p = c.allocate_next_mc_port(raw_mc_p, exclude_profile=prof_slug_pj)
        if free_mc_p != raw_mc_p:
            print(f"[INFO] Port {raw_mc_p} already assigned to another profile; using local TCP port {free_mc_p} for '{prof_slug_pj}'.")
        cfg["mc_port"] = free_mc_p
    if payload.get("voicechat_port") is not None:
        try:
            raw_vc_p = int(payload["voicechat_port"])
        except (TypeError, ValueError):
            print(f"[FAIL] Invalid voicechat_port in pairing token: {payload.get('voicechat_port')!r}", file=sys.stderr)
            return 1
        if not (0 <= raw_vc_p <= 65535):
            print(f"[FAIL] Out-of-range voicechat_port in pairing token: {raw_vc_p}", file=sys.stderr)
            return 1
        free_vc_p = c.allocate_next_vc_port(raw_vc_p, exclude_profile=prof_slug_pj)
        if free_vc_p != raw_vc_p:
            print(f"[INFO] VoiceChat port {raw_vc_p} already assigned to another profile; using local UDP port {free_vc_p}.")
        cfg["voicechat_port"] = free_vc_p
    if os.name != "nt":
        cfg["tmux_session"] = f"mc-{c._slugify_profile(prof_slug_pj)}"
    if cfg.get("server_dir"):
        c.sync_local_server_port_files(cfg["server_dir"], int(cfg.get("mc_port") or 25565), int(cfg.get("voicechat_port") or 0))

    cfg["peers"] = dict(cfg.get("peers") or {})
    if peer.get("node_id") and peer["node_id"] != my_id:
        c.merge_remote_peers(cfg, {peer["node_id"]: peer}, persist=False)
    if isinstance(payload.get("all_peers"), dict):
        c.merge_remote_peers(cfg, payload["all_peers"], persist=False)
    cfg["peers"].pop(my_id, None)
    tok_admins = c.normalize_admins_list(payload.get("admins"))
    if tok_admins:
        cfg["admins"] = tok_admins
    elif payload.get("initial_owner_id"):
        cfg["admins"] = [str(payload["initial_owner_id"]).strip()]
    elif peer.get("node_id"):
        cfg["admins"] = [str(peer["node_id"]).strip()]
    tok_owner = str(payload.get("cluster_owner") or "").strip()
    if tok_owner:
        cfg["cluster_owner"] = tok_owner
    elif cfg.get("admins"):
        cfg["cluster_owner"] = str(cfg["admins"][0]).strip()
    if isinstance(payload.get("member_permissions"), dict):
        cfg["member_permissions"] = c.normalize_member_permissions(payload.get("member_permissions"))
    my_seed, _, my_pub = c.ensure_node_keypair()
    cfg["public_key"] = my_pub
    c.save_cluster_config(cfg)
    try:
        c.ensure_server_marker(cfg)
    except Exception:
        pass
    if os.environ.get("MC_SERVER_PROFILE", "").strip() and cfg.get("profile_name"):
        c.set_active_profile_name(str(cfg["profile_name"]))

    own = c.load_ownership(cfg)
    own["cluster_id"] = cfg["cluster_id"]
    own["epoch"] = int(payload.get("epoch") or 1)
    own["owner_id"] = payload["initial_owner_id"]
    own["owner_name"] = payload.get("initial_owner_name") or payload["initial_owner_id"]
    own["mc_state"] = "stopped"
    own["transfer_state"] = "idle"
    c.save_ownership(own)

    c.ensure_local_agent(cfg)

    my_endpoints = []
    raw_my_ip = str(getattr(args, "my_ip", "") or "").strip()
    if raw_my_ip:
        ep_self = _format_endpoint(raw_my_ip, port)
        if ep_self:
            my_endpoints.append(ep_self)
    for ep in c._detect_local_endpoints(port):
        if ep not in my_endpoints:
            my_endpoints.append(ep)
    for ep in (target.get("endpoints") or []):
        ep_s = str(ep or "").strip()
        if ep_s and ep_s not in my_endpoints:
            my_endpoints.append(ep_s)

    if c.cloud_configured(cfg):
        inv_grant = payload.get("invite_grant") if isinstance(payload.get("invite_grant"), dict) else None
        ok_reg, msg_reg, cstate = c.register_cloud_peer(
            cfg,
            node_id=my_id,
            node_name=my_name,
            endpoints=my_endpoints,
            port=port,
            os_name=cfg.get("os", ""),
            invite_grant=inv_grant,
        )
        if not ok_reg:
            try:
                if switched_profile:
                    # Remove failed newly-created profile directory and restore previous active profile
                    failed_prof_dir = _state_dir_fn()
                    if prev_env_prof is None:
                        os.environ.pop("MC_SERVER_PROFILE", None)
                    else:
                        os.environ["MC_SERVER_PROFILE"] = prev_env_prof
                    if prev_active_prof:
                        c.set_active_profile_name(prev_active_prof)
                    if (not new_prof_existed) and failed_prof_dir.parent.name == "profiles" and failed_prof_dir.is_dir():
                        import shutil as _sh_rb
                        _sh_rb.rmtree(failed_prof_dir, ignore_errors=True)
                else:
                    if prev_cfg_existed:
                        c.save_cluster_config(prev_cfg_snapshot)
                    else:
                        prev_cfg_path.unlink(missing_ok=True)
                    if prev_own_existed:
                        prev_own_path.write_text(prev_own_raw, encoding="utf-8")
                    else:
                        prev_own_path.unlink(missing_ok=True)
            except Exception:
                pass
            print(f"[FAIL] Cloud registration failed: {msg_reg}", file=sys.stderr)
            print("  Ask the Cluster Owner/Admin to generate a fresh invite with 'mcserver pair-init --invite'.", file=sys.stderr)
            return 1
        if cstate:
            own = c.load_ownership(cfg)
            own["epoch"] = int(cstate.get("epoch") or own["epoch"])
            if cstate.get("owner_id"):
                own["owner_id"] = cstate["owner_id"]
                own["owner_name"] = cstate.get("owner_name") or cstate["owner_id"]
            c.save_ownership(own)
            cfg = c.load_cluster_config()

    announced_peers = announce_self_to_peers(cfg, my_endpoints=my_endpoints, port=port)
    cfg = c.load_cluster_config()

    print("\n========== MULTI-HOST PAIRING COMPLETE ==========")
    print(f"This Host:   {my_name} ({my_id})")
    print(f"Known Peers: {', '.join(sorted((cfg.get('peers') or {}).keys())) or 'None'}")
    if announced_peers:
        print(f"Registered:  Sent your endpoints to {', '.join(announced_peers)}")
    elif not c.cloud_configured(cfg) and (cfg.get("peers") or {}):
        print("Notice:      Could not reach inviter right now to register your IP; will auto-sync on first handover (or inviter can run peer-add).")
    print(f"Owner:       {own['owner_name']} ({own['owner_id']}, epoch {own['epoch']})")
    peer_ids = sorted((cfg.get('peers') or {}).keys())
    for pid, ok_p, msg_p, _ in c.query_peers_parallel(cfg, peer_ids, timeout=4.0):
        print(f"Peer Check ({pid}): {'ONLINE (' + msg_p + ')' if ok_p else 'OFFLINE/UNREACHABLE (' + msg_p + ')'}")
    print("\nNext: run 'mcserver on crossplay' (or 'mcserver on local') whenever you want to host.")
    return 0


def cmd_peers(cfg: dict[str, Any]) -> int:
    from utils import ed25519

    c = _cli()
    if c.cloud_configured(cfg):
        c.fetch_cloud_state(cfg)
        cfg = c.load_cluster_config()
    _, _, my_pub = c.ensure_node_keypair()
    my_fp = ed25519.public_key_fingerprint(my_pub)
    owner_id = c.effective_cluster_owner(cfg)
    admins = set(c.normalize_admins_list(cfg.get("admins")))
    print("========== CLUSTER HOSTS ==========")
    print(f"  [SELF] {cfg['node_id']} ({cfg['node_name']}, {cfg['os']})")
    if my_pub:
        print(f"         Ed25519 key: {my_pub} (fp: {my_fp})")
    peers = cfg.get("peers") or {}
    if not peers:
        print("  (no peers configured yet)")
        return 0
    for pid, pinfo in sorted(peers.items()):
        eps = ", ".join(pinfo.get("endpoints") or []) or "none"
        pk = str(pinfo.get("public_key") or "").strip() if isinstance(pinfo, dict) else ""
        if pk:
            try:
                fp = ed25519.public_key_fingerprint(pk)
                key_tag = f"key: pinned {fp}" if fp else "key: pinned"
            except Exception:
                key_tag = "key: INVALID"
        else:
            key_tag = "key: UNPINNED"
        role_tag = " [OWNER]" if owner_id and pid == owner_id else (" [ADMIN]" if pid in admins else "")
        print(f"  [PEER] {pid}{role_tag} ({pinfo.get('name') or pid}) -> {eps}  [{key_tag}]")
    return 0


def cmd_trust_key(cfg: dict[str, Any], rest: list[str], *, owner_default: bool = False) -> int:
    """Explicitly pin a member's (or Cluster Owner's) Ed25519 public key locally."""
    from utils import ed25519

    c = _cli()
    if not cfg.get("enabled"):
        print("[FAIL] Cluster mode is not enabled on this host.", file=sys.stderr)
        return 1
    replace = "--replace" in rest
    pos = [str(a).strip() for a in rest if a != "--replace" and str(a).strip()]
    my_id = str(cfg.get("node_id") or "").strip()
    owner_id = c.effective_cluster_owner(cfg)

    if not pos:
        _, _, my_pub = c.ensure_node_keypair()
        my_fp = ed25519.public_key_fingerprint(my_pub)
        print(f"Your Node ID: {my_id}")
        print(f"Your Ed25519 Key: {my_pub} (fp: {my_fp})")
        if owner_id:
            if owner_id == my_id:
                print(f"Cluster Owner: {owner_id} [YOU]")
            else:
                op = (cfg.get("peers") or {}).get(owner_id)
                opk = str(op.get("public_key") or "").strip() if isinstance(op, dict) else ""
                status = f"pinned (fp: {ed25519.public_key_fingerprint(opk)})" if opk else "UNPINNED"
                print(f"Cluster Owner: {owner_id} [{status}]")
        usage = "mcserver trust-owner [<node_id>] <ed25519_public_key> [--replace]" if owner_default else "mcserver trust-key <node_id> <ed25519_public_key> [--replace]"
        print(f"Usage: {usage}")
        return 0

    if owner_default and len(pos) == 1:
        target_id = owner_id
        raw_key = pos[0]
        if not target_id:
            print("[FAIL] No cluster_owner configured; specify node_id explicitly: mcserver trust-owner <node_id> <public_key>", file=sys.stderr)
            return 1
    elif len(pos) == 2:
        target_id, raw_key = pos[0], pos[1]
    else:
        usage = "mcserver trust-owner [<node_id>] <ed25519_public_key> [--replace]" if owner_default else "mcserver trust-key <node_id> <ed25519_public_key> [--replace]"
        print(f"Usage: {usage}", file=sys.stderr)
        return 2

    if target_id in ("__proto__", "constructor", "prototype") or any(ch.isspace() for ch in target_id) or not target_id:
        print(f"[FAIL] Invalid node_id '{target_id}'.", file=sys.stderr)
        return 1
    if target_id == my_id:
        print("[FAIL] Cannot pin your own node_id as a remote peer.", file=sys.stderr)
        return 1
    try:
        canon_pk = ed25519.normalize_public_key_b64u(raw_key)
    except ValueError as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1

    new_fp = ed25519.public_key_fingerprint(canon_pk)
    with c.cluster_mutex(timeout_seconds=10.0):
        cur_cfg = c.load_cluster_config()
        peers = dict(cur_cfg.get("peers") or {})
        existing = dict(peers.get(target_id)) if isinstance(peers.get(target_id), dict) else {}
        old_pk = str(existing.get("public_key") or "").strip()
        if old_pk and old_pk != canon_pk and not replace:
            try:
                old_fp = ed25519.public_key_fingerprint(old_pk) or "invalid"
            except Exception:
                old_fp = "invalid"
            print(
                f"[FAIL] '{target_id}' already has a different pinned key (fp: {old_fp} != {new_fp}). "
                f"Verify out-of-band and re-run with '--replace' only if '{target_id}' rotated their key.",
                file=sys.stderr,
            )
            return 1
        existing.setdefault("name", target_id)
        existing.setdefault("endpoints", [])
        existing.setdefault("port", 7842)
        existing["public_key"] = canon_pk
        peers[target_id] = existing
        cur_cfg["peers"] = peers
        c.save_cluster_config(cur_cfg)

    print(f"[ OK ] Pinned Ed25519 key for '{target_id}' (fp: {new_fp}).")
    return 0


def cmd_peer_add(cfg: dict[str, Any], args) -> int:
    c = _cli()
    if cfg.get("enabled") and c.cloud_configured(cfg) and not c.is_cluster_admin(cfg):
        print("[FAIL] Admin permission required to register a peer on the Cloud coordinator.", file=sys.stderr)
        return 1
    pid = str(args.id).strip()
    if not pid or pid == cfg["node_id"]:
        print("[FAIL] Provide a valid peer --id different from this node_id.", file=sys.stderr)
        return 1
    revoked = {str(x).strip() for x in (cfg.get("revoked_peers") or []) if str(x).strip()}
    if pid in revoked:
        print(f"[FAIL] Peer '{pid}' is revoked from this cluster. Cannot re-add via peer-add.", file=sys.stderr)
        return 1
    port = int(args.port or cfg.get("agent_port") or 7842)
    name = str(args.name or pid).strip()
    eps: list[str] = []
    for raw_ip in (args.ip or []):
        ep = _format_endpoint(str(raw_ip), port)
        if ep and ep not in eps:
            eps.append(ep)
    if not eps:
        print("[FAIL] Provide at least one peer IP/endpoint with '--ip <ip_or_host>[:port]'.", file=sys.stderr)
        return 1
    if c.cloud_configured(cfg):
        ok_reg, msg_reg, _ = c.register_cloud_peer(cfg, node_id=pid, node_name=name, endpoints=eps, port=port)
        if not ok_reg:
            print(f"[FAIL] Cloud coordinator rejected peer '{pid}': {msg_reg}", file=sys.stderr)
            return 1
    c.merge_remote_peers(cfg, {pid: {"name": name, "endpoints": eps, "port": port}}, persist=True)
    print(f"[ OK ] Added/updated peer '{pid}' ({name}): {', '.join(eps) or 'no endpoints'}")
    return 0


def cmd_peer_remove(cfg: dict[str, Any], node_id: str) -> int:
    c = _cli()
    if cfg.get("enabled") and not c.is_cluster_admin(cfg):
        print("[FAIL] Admin permission required to remove a cluster peer.", file=sys.stderr)
        return 1
    pid = str(node_id or "").strip()
    if not pid:
        print("[FAIL] Usage: mcserver peer-remove <node_id>", file=sys.stderr)
        return 1
    if pid == str(cfg.get("node_id") or "").strip():
        print("[FAIL] Cannot remove yourself. Use 'mcserver leave' to leave the cluster.", file=sys.stderr)
        return 1
    owner_id = c.effective_cluster_owner(cfg)
    cur_admins = c.normalize_admins_list(cfg.get("admins"))
    if owner_id and pid == owner_id:
        print(f"[FAIL] Cannot remove the Cluster Owner ('{owner_id}'). Transfer ownership first.", file=sys.stderr)
        return 1
    if pid in cur_admins and not c.is_cluster_owner(cfg):
        print(f"[FAIL] Only the Cluster Owner can remove another admin ('{pid}').", file=sys.stderr)
        return 1
    if c.cloud_configured(cfg):
        ok_rm, msg_rm, _ = c.remove_cloud_peer(cfg, pid)
        if not ok_rm:
            print(f"[FAIL] Cloud coordinator rejected removing peer '{pid}': {msg_rm}", file=sys.stderr)
            return 1
    peers = dict(cfg.get("peers") or {})
    existed = pid in peers
    peers.pop(pid, None)
    cfg["peers"] = peers
    cfg["admins"] = [a for a in cur_admins if a != pid]
    mp = dict(cfg.get("member_permissions") or {})
    mp.pop(pid, None)
    cfg["member_permissions"] = mp
    my_seed, _, my_pub = c.ensure_node_keypair()
    cfg["public_key"] = my_pub
    c.save_cluster_config(cfg)
    print(f"[ OK ] Removed peer '{pid}' (local={'removed' if existed else 'not present'}).")
    return 0


def _is_encrypted_endpoint(endpoint: str) -> bool:
    """True for loopback or Tailscale addresses, where plain HTTP is not exposed to the LAN."""
    raw = str(endpoint or "").strip()
    if not raw:
        return False
    if raw.startswith("[") and "]:" in raw:
        host = raw[1:].split("]:", 1)[0].strip().lower()
    elif raw.startswith("[") and raw.endswith("]"):
        host = raw[1:-1].strip().lower()
    elif raw.count(":") == 1:
        host = raw.split(":", 1)[0].strip().lower()
    else:
        host = raw.lower()
    if host == "localhost" or host.endswith(".ts.net"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    nets = ("100.64.0.0/10", "fd7a:115c:a1e0::/48")
    return ip.is_loopback or any(ip in ipaddress.ip_network(n) for n in nets)


def announce_self_to_peers(
    cfg: dict[str, Any],
    *,
    my_endpoints: list[str] | None = None,
    port: int = 0,
) -> list[str]:
    """Announce this node's endpoints to known online peers via signed POST /v1/cluster/peer-join."""
    c = _cli()
    secret = str(cfg.get("cluster_secret") or "")
    my_id = str(cfg.get("node_id") or "").strip()
    if not secret or not my_id or c.requests is None:
        return []
    eff_port = int(port or cfg.get("agent_port") or 7842)
    eps = [str(x).strip() for x in (my_endpoints or []) if str(x).strip()]
    if not eps:
        for ep in c._detect_local_endpoints(eff_port):
            if ep not in eps:
                eps.append(ep)
    if not eps:
        return []

    peers = dict(cfg.get("peers") or {})
    peer_ids = [pid for pid in sorted(peers.keys()) if pid != my_id]
    if not peer_ids:
        return []

    _, _, my_pub = c.ensure_node_keypair()
    payload = {
        "node_id": my_id,
        "name": str(cfg.get("node_name") or my_id),
        "endpoints": eps,
        "port": eff_port,
        "os": str(cfg.get("os") or ""),
        "public_key": my_pub,
    }
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")

    def _notify_one(pid: str) -> tuple[str, dict[str, Any] | None]:
        for ep in c.peer_endpoints(cfg, pid):
            try:
                hdrs = c.sign_cluster_headers(secret, "POST", "/v1/cluster/peer-join", body, sender_id=my_id)
                hdrs["Content-Type"] = "application/json"
                r = c.requests.post(f"http://{ep}/v1/cluster/peer-join", data=body, headers=hdrs, timeout=4.0)
                if r.status_code == 200:
                    data = r.json()
                    return pid, (data if isinstance(data, dict) else {})
            except Exception:
                continue
        return pid, None

    ack_ids: list[str] = []
    discovered: dict[str, Any] = {}
    if len(peer_ids) == 1:
        pid, data = _notify_one(peer_ids[0])
        if data is not None:
            ack_ids.append(pid)
            if isinstance(data.get("peers"), dict):
                discovered.update(data["peers"])
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(peer_ids))) as pool:
            for pid, data in pool.map(_notify_one, peer_ids):
                if data is not None:
                    ack_ids.append(pid)
                    if isinstance(data.get("peers"), dict):
                        discovered.update(data["peers"])
    if discovered:
        c.merge_remote_peers(cfg, discovered, persist=True)
    return ack_ids


def _post_signed_to_peer(cfg: dict[str, Any], secret: str, peer_id: str, path: str, payload: dict[str, Any], timeout: float = 5.0) -> tuple[bool, str]:
    c = _cli()
    if c.requests is None:
        return False, "requests missing"
    eps = c.peer_endpoints(cfg, peer_id)
    if not eps:
        return False, "no endpoints"
    if "new_secret" in payload and os.environ.get("MC_ALLOW_PLAINTEXT_ROTATE") != "1":
        eps = [ep for ep in eps if _is_encrypted_endpoint(ep)]
        if not eps:
            return False, "no Tailscale endpoint; secret not sent over plain HTTP"
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    last_err = "unreachable"
    for ep in eps:
        try:
            hdrs = c.sign_cluster_headers(secret, "POST", path, body, sender_id=cfg["node_id"])
            hdrs["Content-Type"] = "application/json"
            r = c.requests.post(f"http://{ep}{path}", data=body, headers=hdrs, timeout=timeout)
            if r.status_code == 200:
                return True, ep
            last_err = f"HTTP {r.status_code}"
        except Exception as e:
            last_err = str(e)
    return False, last_err


def _post_to_peers_parallel(
    cfg: dict[str, Any],
    secret: str,
    peer_ids: list[str],
    path: str,
    payload: dict[str, Any],
) -> list[tuple[str, bool, str]]:
    """Broadcast a signed POST to multiple peers concurrently, preserving input order."""
    c = _cli()
    if not peer_ids:
        return []
    if len(peer_ids) == 1:
        pid = peer_ids[0]
        ok_r, msg_r = c._post_signed_to_peer(cfg, secret, pid, path, payload)
        return [(pid, bool(ok_r), str(msg_r))]
    results_map: dict[str, tuple[bool, str]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(peer_ids))) as pool:
        futs = {
            pool.submit(c._post_signed_to_peer, cfg, secret, pid, path, payload): pid
            for pid in peer_ids
        }
        for fut in concurrent.futures.as_completed(futs):
            pid_done = futs[fut]
            try:
                ok_r, msg_r = fut.result()
                results_map[pid_done] = (bool(ok_r), str(msg_r))
            except Exception as exc:
                results_map[pid_done] = (False, str(exc))
    return [(pid, *results_map[pid]) for pid in peer_ids]


def _rotate_cluster_secret_and_sync(cfg: dict[str, Any], *, revoked_node_id: str = "") -> tuple[list[str], list[str]]:
    """Generate a new cluster_secret, push to online trusted peers, and persist locally."""
    c = _cli()
    old_secret = str(cfg.get("cluster_secret") or "")
    new_secret = c.generate_cluster_secret()
    peers = dict(cfg.get("peers") or {})
    if revoked_node_id:
        peers.pop(revoked_node_id, None)

    rotated_ok: list[str] = []
    rotate_offline: list[str] = []
    peer_list = sorted(peers.keys())
    if peer_list:
        payload: dict[str, Any] = {"new_secret": new_secret}
        if revoked_node_id:
            payload["revoked_node_id"] = revoked_node_id
        for other_id, ok_r, msg_r in _post_to_peers_parallel(cfg, old_secret, peer_list, "/v1/cluster/rotate-secret", payload):
            if ok_r:
                rotated_ok.append(other_id)
            else:
                rotate_offline.append(f"{other_id} ({msg_r})")

    with c.cluster_mutex(timeout_seconds=10.0):
        cur_cfg = c.load_cluster_config()
        if revoked_node_id:
            cur_peers = dict(cur_cfg.get("peers") or {})
            cur_peers.pop(revoked_node_id, None)
            cur_cfg["peers"] = cur_peers
            cur_admins = [a for a in c.normalize_admins_list(cur_cfg.get("admins")) if a != revoked_node_id]
            if cur_admins:
                cur_cfg["admins"] = cur_admins
            cur_perms = c.normalize_member_permissions(cur_cfg.get("member_permissions"))
            if revoked_node_id in cur_perms:
                cur_perms.pop(revoked_node_id, None)
                cur_cfg["member_permissions"] = cur_perms
            rev = list(cur_cfg.get("revoked_peers") or [])
            if revoked_node_id not in rev:
                rev.append(revoked_node_id)
            cur_cfg["revoked_peers"] = rev
            cur_cfg["signed_policy"] = {}
        cur_cfg["cluster_secret"] = new_secret
        c.save_cluster_config(cur_cfg)
    return rotated_ok, rotate_offline


def _print_post_rotation_steps(cfg: dict[str, Any], rotated_ok: list[str], rotate_offline: list[str]) -> None:
    c = _cli()
    if rotated_ok:
        print(f"  - Synced new secret to online peers: {', '.join(rotated_ok)}")
    if rotate_offline:
        print(f"  [WARN] Offline trusted peers still hold old secret: {', '.join(rotate_offline)}")
        print("         Run 'mcserver pair-init --invite' and share the new token with those offline friends.")
    if c.cloud_configured(cfg):
        print("  [ACTION REQUIRED FOR CLOUD MODE]:")
        print("    1. Update Worker secret: cd cloudflare_worker && npx wrangler secret put CLUSTER_SECRET")
        print("       (Or update this cluster's entry in CLUSTER_SECRETS JSON if sharing one Worker across multiple clusters)")
        print("       (new secret saved in cluster_config.json -> 'cluster_secret')")
        print("    2. Rotate your Cloud storage secret (Azure Container SAS URL or S3 Access Key) so any leaked invite link expires.")


def cmd_rotate_secret(cfg: dict[str, Any]) -> int:
    """Rotate shared cluster_secret across online peers without kicking any peer ID."""
    c = _cli()
    if not cfg.get("enabled") or not cfg.get("cluster_secret"):
        print("[FAIL] Cluster mode is not enabled on this host.", file=sys.stderr)
        return 1
    if not c.is_cluster_admin(cfg):
        print("[FAIL] Admin permission required to rotate cluster_secret.", file=sys.stderr)
        return 1
    rotated_ok, rotate_offline = _rotate_cluster_secret_and_sync(cfg)
    print("\n[ OK ] Rotated shared cluster_secret.")
    print("  - Previously generated invite tokens are now invalid.")
    _print_post_rotation_steps(cfg, rotated_ok, rotate_offline)
    return 0


def cmd_kick(cfg: dict[str, Any], target_id: str, *, force: bool = False) -> int:
    c = _cli()
    pid = str(target_id or "").strip()
    if not pid:
        print("[FAIL] Usage: mcserver kick <node_id> [--force]", file=sys.stderr)
        return 1
    if pid == cfg["node_id"]:
        print("[FAIL] Cannot kick yourself. Use 'mcserver leave' to leave the cluster.", file=sys.stderr)
        return 1
    if not cfg.get("enabled") or not cfg.get("cluster_secret"):
        print("[FAIL] Cluster mode is not enabled on this host.", file=sys.stderr)
        return 1
    if not c.is_cluster_admin(cfg):
        print("[FAIL] Admin permission required to kick a cluster member.", file=sys.stderr)
        return 1
    owner_id = c.effective_cluster_owner(cfg)
    cur_admins = c.normalize_admins_list(cfg.get("admins"))
    if owner_id and pid == owner_id:
        print(f"[FAIL] Cannot kick the Cluster Owner ('{owner_id}'). Transfer ownership first.", file=sys.stderr)
        return 1
    if pid in cur_admins and not c.is_cluster_owner(cfg):
        print(f"[FAIL] Only the Cluster Owner can kick another admin ('{pid}').", file=sys.stderr)
        return 1

    own = c.load_ownership(cfg)
    active_owner = str(own.get("owner_id") or "")
    active_epoch = own.get("epoch")
    if c.cloud_configured(cfg):
        ok_cs, _, cs = c.fetch_cloud_state(cfg)
        if ok_cs and cs.get("owner_id"):
            active_owner = str(cs.get("owner_id") or "")
            active_epoch = cs.get("epoch") or active_epoch
    if active_owner == pid and not force:
        print(
            f"[FAIL] '{pid}' currently holds active ownership (epoch {active_epoch}).\n"
            "Take hosting back first ('mcserver on' or 'mcserver recover --confirm-peer-offline'), or pass --force.",
            file=sys.stderr,
        )
        return 1

    existed = pid in (cfg.get("peers") or {})
    rotated_ok, rotate_offline = _rotate_cluster_secret_and_sync(cfg, revoked_node_id=pid)

    if c.cloud_configured(cfg):
        ok_rm, msg_rm, _ = c.remove_cloud_peer(cfg, pid)
        try:
            with c.cluster_mutex(timeout_seconds=10.0):
                cur_k = c.load_cluster_config()
                pend = [str(x).strip() for x in (cur_k.get("pending_revocations") or []) if str(x).strip()]
                if ok_rm:
                    new_pend = [x for x in pend if x != pid]
                else:
                    new_pend = pend if pid in pend else [*pend, pid]
                if new_pend != pend:
                    cur_k["pending_revocations"] = new_pend[-256:]
                    c.save_cluster_config(cur_k)
        except Exception:
            pass
        if not ok_rm:
            print(f"[WARN] Cloud coordinator did not remove '{pid}' ({msg_rm}). Kept in pending_revocations; rotate Worker CLUSTER_SECRET and retry remove-peer.", file=sys.stderr)

    print(f"\n[ OK ] Kicked '{pid}' (removed={'yes' if existed else 'not in local peers'}, added to revoked_peers).")
    print("  - Rotated cluster_secret (old tokens/requests from that peer are now rejected!).")
    _print_post_rotation_steps(cfg, rotated_ok, rotate_offline)
    print("  - Tailscale: unshare/remove their machine in Tailscale Admin if shared across accounts.")
    return 0


def cmd_leave(cfg: dict[str, Any], *, force_abandon: bool = False) -> int:
    c = _cli()
    rt = c.inspect_minecraft_runtime(
        cfg["server_dir"],
        server_jar=cfg.get("server_jar", "fabric-server-launch.jar"),
        tmux_session=cfg.get("tmux_session", "mc-cardboard"),
        mc_port=int(cfg.get("mc_port", 25565)),
    )
    if rt["running"]:
        print("[FAIL] Stop Minecraft first ('mcserver off') before leaving the cluster.", file=sys.stderr)
        return 1

    my_id = cfg["node_id"]
    own = c.load_ownership(cfg)
    if str(own.get("mc_state") or "") == "paused" and not force_abandon:
        print("[FAIL] Server is currently paused with providers active. Run 'mcserver off' first before leaving.", file=sys.stderr)
        return 1
    peers = dict(cfg.get("peers") or {})
    still_sole_unsynced_owner = bool(cfg.get("enabled") and own.get("owner_id") == my_id and peers)
    if still_sole_unsynced_owner and c.cloud_configured(cfg):
        ok_cs, _, cs = c.fetch_cloud_state(cfg)
        if ok_cs:
            c_owner = str(cs.get("owner_id") or "")
            c_mc = str(cs.get("mc_state") or "stopped")
            c_sync = str(cs.get("sync_state") or "")
            if (c_owner and c_owner != my_id) or (c_mc == "stopped" and c_sync == "synced"):
                still_sole_unsynced_owner = False
    if still_sole_unsynced_owner and not force_abandon:
        print(
            "[FAIL] You currently hold active server ownership.\n"
            "Have another friend run 'mcserver on' / 'mcserver handover' first so they have the latest world,\n"
            "or pass --force-abandon if the cluster is shutting down.",
            file=sys.stderr,
        )
        return 1

    if cfg.get("enabled") and peers and bool(c.effective_cluster_owner(cfg)) and c.is_cluster_owner(cfg) and not force_abandon:
        print(
            "[FAIL] You are the Cluster Owner. Run 'mcserver owner transfer <node_id>' first,\n"
            "or pass --force-abandon if the cluster is shutting down.",
            file=sys.stderr,
        )
        return 1

    if c.cloud_configured(cfg):
        ok_rm, msg_rm, _ = c.remove_cloud_peer(cfg, my_id)
        if not ok_rm and not force_abandon:
            print(
                f"[FAIL] Cloud coordinator rejected leaving cluster: {msg_rm}\n"
                "Local config and cluster secret were preserved. Resolve (e.g. transfer ownership first) or pass --force-abandon.",
                file=sys.stderr,
            )
            return 1
        if not ok_rm:
            print(f"[WARN] Proceeding with --force-abandon despite Cloud remove-peer error: {msg_rm}", file=sys.stderr)

    secret = str(cfg.get("cluster_secret") or "")
    notified: list[str] = []
    peer_list = sorted(peers.keys())
    if secret and peer_list:
        notified = [
            pid_done
            for pid_done, ok_l, _ in _post_to_peers_parallel(cfg, secret, peer_list, "/v1/cluster/peer-leave", {"node_id": my_id})
            if ok_l
        ]

    with c.cluster_mutex(timeout_seconds=10.0):
        cur_cfg = c.load_cluster_config()
        cur_cfg["enabled"] = False
        cur_cfg["cluster_secret"] = ""
        cur_cfg["cloud_coordinator_url"] = ""
        cur_cfg["cloud_storage_type"] = ""
        cur_cfg["cloud_auth_mode"] = ""
        cur_cfg["cloud_blob_sas_url"] = ""
        cur_cfg["cloud_s3_endpoint"] = ""
        cur_cfg["cloud_s3_bucket"] = ""
        cur_cfg["cloud_s3_region"] = ""
        cur_cfg["cloud_s3_access_key"] = ""
        cur_cfg["cloud_s3_secret_key"] = ""
        cur_cfg["cloud_prefix"] = ""
        cur_cfg["coordinator_url"] = ""
        cur_cfg["peers"] = {}
        cur_cfg["cluster_owner"] = ""
        cur_cfg["admins"] = []
        cur_cfg["member_permissions"] = {}
        cur_cfg["revoked_peers"] = []
        cur_cfg["signed_policy"] = {}
        saved_cfg = c.save_cluster_config(cur_cfg)
        own_clr = c.load_ownership(saved_cfg)
        own_clr["owner_id"] = saved_cfg["node_id"]
        own_clr["owner_name"] = saved_cfg["node_name"]
        own_clr["mc_state"] = "stopped"
        own_clr["transfer_state"] = "idle"
        own_clr["pending_new_owner"] = ""
        own_clr["transfer_id"] = ""
        own_clr.pop("pending_cloud_sync", None)
        own_clr.pop("last_cloud_sync_error", None)
        own_clr.pop("last_cloud_sync_error_at", None)
        c.save_ownership(own_clr)

    print(f"\n[ OK ] Left cluster '{cfg.get('cluster_id')}' cleanly.")
    if notified:
        print(f"  - Unregistered from peers: {', '.join(notified)}")
    print("  - Cleared cluster secret & cloud tokens locally (Minecraft world/backups preserved).")
    print("  - Run 'uninstall.sh' (Linux) or 'uninstall.bat' (Windows) anytime if you also want to uninstall mcserver.")
    return 0


def cmd_admin(cfg: dict[str, Any], rest: list[str]) -> int:
    """View or update cluster admin roles (only Cluster Owner can promote/demote admins)."""
    c = _cli()
    if not cfg.get("enabled"):
        print("[FAIL] Cluster mode is not enabled on this host.", file=sys.stderr)
        return 1
    sub = str(rest[0]).strip().lower() if rest else "list"
    admins = c.normalize_admins_list(cfg.get("admins"))
    owner_id = c.effective_cluster_owner(cfg)
    peers = dict(cfg.get("peers") or {})
    my_id = str(cfg.get("node_id") or "").strip()

    if sub in ("list", "ls", "show"):
        print("\n========== CLUSTER ROLES ==========")
        if not owner_id and not admins:
            print("  (Legacy open cluster — all paired members currently have full access)")
            print(f"  To claim Cluster Owner & lock down roles, run: mcserver admin add {my_id}")
        else:
            all_ids = sorted({x for x in ([owner_id, my_id] + admins + list(peers.keys())) if x})
            for nid in all_ids:
                tag = " [YOU]" if nid == my_id else ""
                p_name = cfg.get("node_name") if nid == my_id else str((peers.get(nid) or {}).get("name") or nid)
                if nid == owner_id:
                    role = "OWNER"
                elif nid in admins:
                    role = "ADMIN"
                else:
                    role = "HOST "
                print(f"  [{role}] {p_name} ({nid}){tag}")
        return 0

    if sub not in ("add", "promote", "remove", "demote") or len(rest) < 2 or not str(rest[1]).strip():
        print("Usage: mcserver admin [list | add <node_id> | remove <node_id>]", file=sys.stderr)
        return 2

    if not c.is_cluster_owner(cfg):
        print("[FAIL] Only the Cluster Owner can promote or demote admins.", file=sys.stderr)
        return 1

    target_id = str(rest[1]).strip()
    was_legacy_empty = not admins and not owner_id
    if was_legacy_empty:
        admins = [my_id]
        owner_id = my_id
    elif owner_id and owner_id not in admins:
        admins = [owner_id] + admins

    if sub in ("add", "promote"):
        if target_id != my_id and target_id not in peers:
            print(f"[FAIL] Unknown peer '{target_id}'. Add or pair them first.", file=sys.stderr)
            return 1
        if not was_legacy_empty and target_id in admins:
            print(f"[INFO] '{target_id}' is already a cluster admin.")
            return 0
        new_admins = admins if (was_legacy_empty and target_id == my_id) else (admins + [target_id])
    else:
        if target_id == owner_id:
            print(f"[FAIL] Cannot demote the Cluster Owner ('{owner_id}'). Transfer ownership first.", file=sys.stderr)
            return 1
        if target_id not in admins:
            print(f"[INFO] '{target_id}' is not an admin.")
            return 0
        if len(admins) <= 1:
            print("[FAIL] Cannot remove the last remaining cluster admin.", file=sys.stderr)
            return 1
        new_admins = [a for a in admins if a != target_id]

    prev_admins = c.normalize_admins_list(cfg.get("admins"))
    prev_owner = str(cfg.get("cluster_owner") or "").strip()
    prev_perms = c.normalize_member_permissions(cfg.get("member_permissions"))
    with c.cluster_mutex(timeout_seconds=10.0):
        cur_cfg = c.load_cluster_config()
        if not str(cur_cfg.get("cluster_owner") or "").strip():
            cur_cfg["cluster_owner"] = owner_id
        cur_cfg["admins"] = new_admins
        cur_perms = c.normalize_member_permissions(cur_cfg.get("member_permissions"))
        if target_id in cur_perms:
            cur_perms.pop(target_id, None)
            cur_cfg["member_permissions"] = cur_perms
        c.save_cluster_config(cur_cfg)

    if c.cloud_configured(cfg):
        ok_ca, msg_ca, _ = c.set_cloud_admins(cfg, new_admins)
        if not ok_ca:
            with c.cluster_mutex(timeout_seconds=10.0):
                rev_cfg = c.load_cluster_config()
                rev_cfg["admins"] = prev_admins
                rev_cfg["cluster_owner"] = prev_owner
                rev_cfg["member_permissions"] = prev_perms
                c.save_cluster_config(rev_cfg)
            print(f"[FAIL] Cloud coordinator rejected admin change: {msg_ca}", file=sys.stderr)
            return 1

    secret = str(cfg.get("cluster_secret") or "")
    peer_list = sorted(peers.keys())
    if secret and peer_list:
        sync_body: dict[str, Any] = {"admins": new_admins, "cluster_owner": owner_id}
        try:
            from utils.cluster_state import sign_permission_policy
            with c.cluster_mutex(timeout_seconds=10.0):
                cur_for_pol = c.load_cluster_config()
                if str(cur_for_pol.get("node_id") or "").strip() == owner_id:
                    signed_pol = sign_permission_policy(cur_for_pol)
                    cur_for_pol["signed_policy"] = signed_pol
                    c.save_cluster_config(cur_for_pol)
                    sync_body["signed_policy"] = signed_pol
        except Exception:
            pass
        res_p = _post_to_peers_parallel(
            cfg,
            secret,
            peer_list,
            "/v1/cluster/admins-sync",
            sync_body,
        )
        ok_peers = [pid for pid, ok_r, _ in res_p if ok_r]
        off_peers = [pid for pid, ok_r, _ in res_p if not ok_r]
        if ok_peers:
            print(f"  - Synced admin list to online peers: {', '.join(ok_peers)}")
        if off_peers:
            print(f"  - Offline peers will sync automatically when Cloud/peer reconnects: {', '.join(off_peers)}")

    verb = "Promoted" if sub in ("add", "promote") else "Demoted"
    try:
        with c.cluster_mutex(timeout_seconds=5.0):
            own_h = c.load_ownership(cfg)
            c.append_history(own_h, "admins_updated", f"{verb.lower()}={target_id} by={my_id}")
            c.save_ownership(own_h)
    except Exception:
        pass
    print(f"[ OK ] {verb} '{target_id}'. Owner: {owner_id} | Admins: {', '.join(new_admins)}")
    return 0


def cmd_owner(cfg: dict[str, Any], rest: list[str]) -> int:
    """View or transfer the single main Cluster Owner role."""
    c = _cli()
    if not cfg.get("enabled"):
        print("[FAIL] Cluster mode is not enabled on this host.", file=sys.stderr)
        return 1
    sub = str(rest[0]).strip().lower() if rest else "show"
    owner_id = c.effective_cluster_owner(cfg)
    my_id = str(cfg.get("node_id") or "").strip()
    peers = dict(cfg.get("peers") or {})

    if sub in ("show", "status", "list"):
        if not owner_id:
            print("Cluster Owner: (Legacy open cluster — unset)")
        else:
            you = " [YOU]" if owner_id == my_id else ""
            o_name = cfg.get("node_name") if owner_id == my_id else str((peers.get(owner_id) or {}).get("name") or owner_id)
            print(f"Cluster Owner: {o_name} ({owner_id}){you}")
        return 0

    if sub not in ("transfer", "shift", "set") or len(rest) < 2 or not str(rest[1]).strip():
        print("Usage: mcserver owner [show | transfer <node_id>]", file=sys.stderr)
        return 2

    if not c.is_cluster_owner(cfg):
        print("[FAIL] Only the current Cluster Owner can transfer ownership.", file=sys.stderr)
        return 1

    target_id = str(rest[1]).strip()
    if target_id == owner_id:
        print(f"[INFO] '{target_id}' is already the Cluster Owner.")
        return 0
    if target_id != my_id and target_id not in peers:
        print(f"[FAIL] Unknown peer '{target_id}'. Add or pair them first.", file=sys.stderr)
        return 1
    if target_id != my_id and not str((peers.get(target_id) or {}).get("public_key") or "").strip():
        print(f"[FAIL] Cannot transfer ownership to '{target_id}' without a pinned Ed25519 key.", file=sys.stderr)
        return 1

    prev_owner = str(cfg.get("cluster_owner") or "").strip()
    prev_admins = c.normalize_admins_list(cfg.get("admins"))
    prev_perms = c.normalize_member_permissions(cfg.get("member_permissions"))
    prev_signed_policy = dict(cfg.get("signed_policy")) if isinstance(cfg.get("signed_policy"), dict) else {}
    new_admins = list(prev_admins) if prev_admins else ([my_id] if my_id else [])
    if target_id not in new_admins:
        new_admins.append(target_id)
    if prev_owner and prev_owner not in new_admins:
        new_admins.insert(0, prev_owner)

    with c.cluster_mutex(timeout_seconds=10.0):
        cur_cfg = c.load_cluster_config()
        prev_perms = c.normalize_member_permissions(cur_cfg.get("member_permissions"))
        prev_signed_policy = dict(cur_cfg.get("signed_policy")) if isinstance(cur_cfg.get("signed_policy"), dict) else {}
        cur_cfg["cluster_owner"] = target_id
        cur_cfg["admins"] = new_admins
        cur_perms = c.normalize_member_permissions(cur_cfg.get("member_permissions"))
        if target_id in cur_perms:
            cur_perms.pop(target_id, None)
            cur_cfg["member_permissions"] = cur_perms
        cur_cfg["signed_policy"] = {}
        c.save_cluster_config(cur_cfg)

    if c.cloud_configured(cfg):
        ok_co, msg_co, _ = c.set_cloud_owner(cfg, target_id)
        if not ok_co:
            with c.cluster_mutex(timeout_seconds=10.0):
                rev_cfg = c.load_cluster_config()
                rev_cfg["cluster_owner"] = prev_owner
                rev_cfg["admins"] = prev_admins
                rev_cfg["member_permissions"] = prev_perms
                rev_cfg["signed_policy"] = prev_signed_policy
                c.save_cluster_config(rev_cfg)
            print(f"[FAIL] Cloud coordinator rejected owner transfer: {msg_co}", file=sys.stderr)
            return 1

    secret = str(cfg.get("cluster_secret") or "")
    peer_list = sorted(peers.keys())
    if secret and peer_list:
        res_p = _post_to_peers_parallel(
            cfg,
            secret,
            peer_list,
            "/v1/cluster/owner-transfer",
            {"new_owner": target_id, "admins": new_admins},
        )
        ok_peers = [pid for pid, ok_r, _ in res_p if ok_r]
        off_peers = [pid for pid, ok_r, _ in res_p if not ok_r]
        if ok_peers:
            print(f"  - Synced new Cluster Owner to online peers: {', '.join(ok_peers)}")
        if off_peers:
            print(f"  - Offline peers will sync when Cloud/peer reconnects: {', '.join(off_peers)}")

    try:
        with c.cluster_mutex(timeout_seconds=5.0):
            own_h = c.load_ownership(cfg)
            c.append_history(own_h, "owner_transferred", f"from={my_id} to={target_id}")
            c.save_ownership(own_h)
    except Exception:
        pass
    print(f"[ OK ] Transferred Cluster Owner to '{target_id}'.")
    return 0


def cmd_perms(cfg: dict[str, Any], rest: list[str]) -> int:
    """View or update per-member permissions (Admins/Owner can configure non-admin members)."""
    c = _cli()
    if not cfg.get("enabled"):
        print("[FAIL] Cluster mode is not enabled on this host.", file=sys.stderr)
        return 1
    sub = str(rest[0]).strip().lower() if rest else "list"
    peers = dict(cfg.get("peers") or {})
    my_id = str(cfg.get("node_id") or "").strip()
    owner_id = c.effective_cluster_owner(cfg)
    admins = c.normalize_admins_list(cfg.get("admins"))

    if sub in ("list", "ls", "show"):
        target_filter = str(rest[1]).strip() if len(rest) > 1 else ""
        member_ids = [target_filter] if target_filter else sorted({x for x in ([my_id] + list(peers.keys()) + admins) if x})
        print("\n========== MEMBER PERMISSIONS ==========")
        for mid in member_ids:
            p_name = cfg.get("node_name") if mid == my_id else str((peers.get(mid) or {}).get("name") or mid)
            role = "OWNER" if mid == owner_id else ("ADMIN" if mid in admins else "HOST ")
            eff = c.get_member_permissions(cfg, mid)
            flags = ", ".join(f"{k}={'on' if v else 'off'}" for k, v in eff.items())
            print(f"  [{role}] {p_name} ({mid}): {flags}")
        return 0

    if sub != "set" or len(rest) < 3:
        valid_keys = ", ".join(c.DEFAULT_MEMBER_PERMS.keys())
        print(f"Usage: mcserver perms [list [node_id] | set <node_id> <perm>=<on|off> ...]\nValid perms: {valid_keys}", file=sys.stderr)
        return 2

    if not c.is_cluster_admin(cfg):
        print("[FAIL] Admin permission required to change member permissions.", file=sys.stderr)
        return 1

    target_id = str(rest[1]).strip()
    if target_id != my_id and target_id not in peers:
        print(f"[FAIL] Unknown peer '{target_id}'. Add or pair them first.", file=sys.stderr)
        return 1
    if owner_id and target_id == owner_id:
        print("[FAIL] Cannot restrict or modify permissions of the Cluster Owner.", file=sys.stderr)
        return 1
    if target_id in admins and not c.is_cluster_owner(cfg):
        print("[FAIL] Only the Cluster Owner can manage admin roles/permissions.", file=sys.stderr)
        return 1

    updates: dict[str, bool] = {}
    for kv in rest[2:]:
        if "=" not in kv:
            print(f"[FAIL] Expected <perm>=<on|off>, got '{kv}'.", file=sys.stderr)
            return 2
        k, v = kv.split("=", 1)
        k = k.strip()
        v_low = v.strip().lower()
        if k not in c.DEFAULT_MEMBER_PERMS:
            print(f"[FAIL] Unknown permission '{k}'. Valid: {', '.join(c.DEFAULT_MEMBER_PERMS.keys())}", file=sys.stderr)
            return 2
        if v_low in ("on", "true", "1", "yes"):
            updates[k] = True
        elif v_low in ("off", "false", "0", "no"):
            updates[k] = False
        else:
            print(f"[FAIL] Invalid value '{v}' for '{k}'. Use on/off.", file=sys.stderr)
            return 2

    prev_all_perms = c.normalize_member_permissions(cfg.get("member_permissions"))
    prev_owner = str(cfg.get("cluster_owner") or "").strip()
    prev_admins = c.normalize_admins_list(cfg.get("admins"))
    was_legacy_empty = not owner_id and not admins
    seeded_owner = my_id if was_legacy_empty else owner_id
    seeded_admins = [my_id] if was_legacy_empty else admins
    next_all_perms = {k: dict(v) for k, v in prev_all_perms.items()}
    cur_target_perms = dict(next_all_perms.get(target_id) or {})
    cur_target_perms.update(updates)
    next_all_perms[target_id] = cur_target_perms
    is_target_admin = target_id in seeded_admins
    full_target_perms = dict(c.get_member_permissions({**cfg, "cluster_owner": seeded_owner, "admins": seeded_admins, "member_permissions": next_all_perms}, target_id))
    # Persist full effective map when overrides exist so remote sync always carries explicit admin restrictions
    if is_target_admin:
        next_all_perms[target_id] = full_target_perms
        cur_target_perms = full_target_perms

    with c.cluster_mutex(timeout_seconds=10.0):
        cur_cfg = c.load_cluster_config()
        if was_legacy_empty:
            cur_cfg["cluster_owner"] = seeded_owner
            cur_cfg["admins"] = seeded_admins
        cur_cfg["member_permissions"] = next_all_perms
        c.save_cluster_config(cur_cfg)

    if c.cloud_configured(cfg):
        if was_legacy_empty:
            ok_sa, msg_sa, _ = c.set_cloud_admins(cfg, seeded_admins)
            if not ok_sa:
                with c.cluster_mutex(timeout_seconds=10.0):
                    rev_cfg = c.load_cluster_config()
                    rev_cfg["member_permissions"] = prev_all_perms
                    rev_cfg["cluster_owner"] = prev_owner
                    rev_cfg["admins"] = prev_admins
                    c.save_cluster_config(rev_cfg)
                print(f"[FAIL] Cloud coordinator rejected admin seeding: {msg_sa}", file=sys.stderr)
                return 1
        ok_cp, msg_cp, _ = c.set_cloud_permissions(cfg, target_id, cur_target_perms)
        if not ok_cp:
            with c.cluster_mutex(timeout_seconds=10.0):
                rev_cfg = c.load_cluster_config()
                rev_cfg["member_permissions"] = prev_all_perms
                if was_legacy_empty:
                    rev_cfg["cluster_owner"] = prev_owner
                    rev_cfg["admins"] = prev_admins
                c.save_cluster_config(rev_cfg)
            print(f"[FAIL] Cloud coordinator rejected permission update: {msg_cp}", file=sys.stderr)
            return 1

    secret = str(cfg.get("cluster_secret") or "")
    peer_list = sorted(peers.keys())
    if secret and peer_list:
        if was_legacy_empty:
            _post_to_peers_parallel(cfg, secret, peer_list, "/v1/cluster/admins-sync", {"admins": seeded_admins, "cluster_owner": seeded_owner})
        res_p = _post_to_peers_parallel(
            cfg,
            secret,
            peer_list,
            "/v1/cluster/perms-sync",
            {"target_id": target_id, "permissions": cur_target_perms},
        )
        ok_peers = [pid for pid, ok_r, _ in res_p if ok_r]
        if ok_peers:
            print(f"  - Synced permissions to online peers: {', '.join(ok_peers)}")

    eff = c.get_member_permissions(c.load_cluster_config(), target_id)
    try:
        with c.cluster_mutex(timeout_seconds=5.0):
            own_h = c.load_ownership(cfg)
            c.append_history(own_h, "permissions_updated", f"target={target_id} by={my_id}")
            c.save_ownership(own_h)
    except Exception:
        pass
    print(f"[ OK ] Updated permissions for '{target_id}': " + ", ".join(f"{k}={'on' if v else 'off'}" for k, v in eff.items()))
    return 0


def _format_history_lines(entries: list[Any], limit: int) -> list[str]:
    lines: list[str] = []
    for item in (entries or [])[-limit:]:
        if not isinstance(item, dict):
            continue
        raw_at = str(item.get("at") or "").strip().replace("T", " ")
        if len(raw_at) >= 19 and (raw_at.endswith("Z") or raw_at.endswith("+00:00")):
            at = f"{raw_at[:19]}Z"
        else:
            at = raw_at[:19]
        ev = str(item.get("event") or "-")
        ep = item.get("epoch", "-")
        own_id = str(item.get("owner_id") or "-")
        det = str(item.get("detail") or "").strip()
        suffix = f" | {det}" if det else ""
        lines.append(f"  [{at or '-'}] {ev} (ep={ep}, host={own_id}){suffix}")
    return lines


def cmd_history(cfg: dict[str, Any], rest: list[str]) -> int:
    """Display Cloud & local cluster activity history (Cluster Owner only)."""
    c = _cli()
    if cfg.get("enabled") and not c.is_cluster_owner(cfg):
        print("[FAIL] Only the Cluster Owner can view full cluster history.", file=sys.stderr)
        return 1
    limit = 25
    for idx, tok in enumerate(rest):
        if tok == "--limit" and idx + 1 < len(rest):
            try:
                limit = max(1, min(100, int(rest[idx + 1])))
            except ValueError:
                pass

    own = c.load_ownership(cfg)
    print("\n========== CLUSTER HISTORY ==========")
    print(
        f"Local State: host={own.get('owner_id') or '-'} | mc={own.get('mc_state') or 'stopped'} "
        f"| transfer={own.get('transfer_state') or 'idle'} | epoch={own.get('epoch', 0)}"
    )
    local_lines = _format_history_lines(list(own.get("history") or []), limit)
    if local_lines:
        print("\n-- Local Host Events --")
        for ln in local_lines:
            print(ln)
    else:
        print("\n-- Local Host Events --\n  (no local events recorded yet)")

    if c.cloud_configured(cfg):
        ok_cs, msg_cs, cs = c.fetch_cloud_state(cfg)
        if ok_cs and isinstance(cs, dict):
            pend = cs.get("pending_start")
            pend_txt = f" | pending={pend.get('phase')}:{pend.get('node_id')}" if isinstance(pend, dict) else ""
            print(
                f"\n-- Cloud Coordinator Events --\n"
                f"Cloud State: host={cs.get('owner_id') or '-'} | mc={cs.get('mc_state') or 'stopped'} "
                f"| sync={cs.get('sync_state') or '-'} | epoch={cs.get('epoch', 0)}{pend_txt}"
            )
            cloud_lines = _format_history_lines(list(cs.get("history") or []), limit)
            if cloud_lines:
                for ln in cloud_lines:
                    print(ln)
            else:
                print("  (no cloud events recorded yet)")
        else:
            print(f"\n-- Cloud Coordinator Events --\n  [WARN] Could not fetch Cloud history: {msg_cs}")
    return 0
