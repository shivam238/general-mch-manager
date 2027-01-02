"""Interactive & scriptable cross-platform Setup Wizard for passmyworld-cli."""
from __future__ import annotations

import base64
import getpass
import json
import os
import platform
import re
import shlex
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

from utils.cloud_sync import cloud_configured, push_server_to_cloud, register_cloud_peer
from utils.cluster_state import (
    DEFAULT_BACKUPS_SUBDIR,
    DEFAULT_SERVER_SUBDIR,
    _slugify_profile,
    allocate_next_agent_port,
    allocate_next_mc_port,
    allocate_next_vc_port,
    find_conflicting_server_profile,
    find_profile,
    find_shared_azure_container,
    find_shared_s3_bucket,
    generate_cluster_secret,
    generate_default_node_id,
    get_active_profile_name,
    get_base_state_dir,
    list_server_profiles,
    load_cluster_config,
    load_ownership,
    merge_remote_peers,
    migrate_legacy_root_profile,
    save_cluster_config,
    save_ownership,
    set_active_profile_name,
    suggest_unique_smp_root,
    sync_local_server_port_files,
)
from utils.providers_win import collect_tailscale_info, get_lan_ipv4


_PREFERRED_JAR_ORDER = (
    "fabric-server-launch.jar",
    "quilt-server-launch.jar",
    "paper",
    "purpur",
    "folia",
    "pufferfish",
    "leaves",
    "leaf",
    "quilt",
    "neoforge",
    "forge",
    "mohist",
    "arclight",
    "catserver",
    "magma",
    "banner",
    "sponge",
    "spigot",
    "server.jar",
)


def slugify_id(raw: str, fallback: str = "my-smp") -> str:
    s = re.sub(r"[^a-zA-Z0-9_-]+", "-", (raw or "").strip().lower()).strip("-_")
    return s or fallback


def _detect_java_version() -> str:
    try:
        r = subprocess.run(
            ["java", "-version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
        )
        out = (r.stderr or "") + "\n" + (r.stdout or "")
        m = re.search(r'version\s+"([^"]+)"', out)
        return m.group(1) if m else ("Installed" if r.returncode == 0 else "Not found")
    except Exception:
        return "Not found"


_PROMPT_COUNTER = 0


def _prompt(label: str, default: str = "") -> str:
    global _PROMPT_COUNTER
    _PROMPT_COUNTER += 1
    suffix = f" [{default}]" if default else ""
    val = input(f"{label}{suffix}: ").strip()
    return val if val else default


def _prompt_int(label: str, default: int, *, min_val: int = 1, max_val: int = 65535) -> int:
    while True:
        raw = _prompt(label, str(default))
        try:
            val = int(raw)
        except ValueError:
            print(f"[WARN] Please enter a valid number ({min_val}-{max_val}).")
            continue
        if val < min_val or val > max_val:
            print(f"[WARN] Port must be between {min_val} and {max_val}.")
            continue
        return val


def _prompt_yes_no(label: str, default_yes: bool = False) -> bool:
    global _PROMPT_COUNTER
    _PROMPT_COUNTER += 1
    hint = "Y/n" if default_yes else "y/N"
    raw = input(f"{label} [{hint}]: ").strip().lower()
    if not raw:
        return default_yes
    return raw in ("y", "yes")


def _validate_ram_spec(raw: str) -> str:
    s = str(raw or "").strip().upper()
    if re.fullmatch(r"\d+[GMK]", s) and _ram_to_kb(s) > 0:
        return s
    return ""


def _ram_to_kb(spec: str) -> int:
    s = str(spec or "").strip().upper()
    if s.endswith("G") and s[:-1].isdigit():
        return int(s[:-1]) * 1024 * 1024
    if s.endswith("M") and s[:-1].isdigit():
        return int(s[:-1]) * 1024
    if s.endswith("K") and s[:-1].isdigit():
        return int(s[:-1])
    return 0


def _prompt_ram(label: str, default: str) -> str:
    while True:
        val = _validate_ram_spec(_prompt(label, default))
        if val:
            return val
        print("[WARN] Enter a valid JVM RAM size like '2G', '4G', or '2048M'.")


def _discover_server_jars(server_dir: Path) -> list[Path]:
    if not server_dir.is_dir():
        return []
    jars = [p for p in server_dir.glob("*.jar") if p.is_file() and "installer" not in p.name.lower()]

    def _rank(p: Path) -> tuple[int, str]:
        low = p.name.lower()
        for idx, pat in enumerate(_PREFERRED_JAR_ORDER):
            if low == pat or pat in low:
                return (idx, low)
        return (len(_PREFERRED_JAR_ORDER), low)

    return sorted(jars, key=_rank)


def _read_server_properties_ports(server_dir: Path) -> tuple[int, int]:
    mc_port = 25565
    vc_port = 24454
    sp = server_dir / "server.properties"
    if sp.is_file():
        try:
            for line in sp.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("server-port="):
                    mc_port = int(line.split("=", 1)[1].strip())
        except Exception:
            pass
    vc_cfg = server_dir / "config" / "voicechat" / "voicechat-server.properties"
    if vc_cfg.is_file():
        try:
            for line in vc_cfg.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("port="):
                    vc_port = int(line.split("=", 1)[1].strip())
        except Exception:
            pass
    return mc_port, vc_port


def resolve_server_layout(raw_path: str | Path, *, cluster_slug: str = "my_mc_server") -> tuple[Path, Path, Path]:
    """Accept either an existing server_dir (with jars/world) or an smp_root folder cleanly."""
    p = Path(raw_path).expanduser().resolve()
    if (p / "server.properties").is_file() or any(p.glob("*.jar")):
        server_dir = p
        smp_root = p.parent
        bkp_name = DEFAULT_BACKUPS_SUBDIR if p.name == DEFAULT_SERVER_SUBDIR else f"{p.name}-{DEFAULT_BACKUPS_SUBDIR}"
        backups_dir = smp_root / bkp_name
        return smp_root, server_dir, backups_dir

    # Check common server subdirectories inside smp_root
    for sub in ("server", "cardboard-server", "minecraft", "mc-server"):
        cand = p / sub
        if cand.is_dir() and ((cand / "server.properties").is_file() or any(cand.glob("*.jar")) or (cand / "world").is_dir()):
            return p, cand, p / DEFAULT_BACKUPS_SUBDIR

    # New folder layout
    smp_root = p if p.name else (Path.home() / "Games" / "minecraft" / cluster_slug)
    return smp_root, smp_root / DEFAULT_SERVER_SUBDIR, smp_root / DEFAULT_BACKUPS_SUBDIR


def _eula_is_accepted(server_dir: Path) -> bool:
    ep = server_dir / "eula.txt"
    if not ep.is_file():
        return False
    try:
        for ln in ep.read_text(encoding="utf-8", errors="replace").splitlines():
            low = ln.strip().lower()
            if low.startswith("eula=") and low.split("=", 1)[1].strip() == "true":
                return True
    except OSError:
        pass
    return False


def _prompt_eula_if_needed(server_dir: Path, *, non_interactive: bool) -> None:
    if non_interactive or not sys.stdin.isatty() or _eula_is_accepted(server_dir):
        return
    if _prompt_yes_no("Do you accept the Minecraft Server EULA (https://aka.ms/MinecraftEULA)?", default_yes=False):
        try:
            (server_dir / "eula.txt").write_text("eula=true\n", encoding="utf-8")
            print("[ OK ] Accepted Mojang EULA in eula.txt.")
        except OSError:
            pass
    else:
        try:
            (server_dir / "eula.txt").write_text("eula=false\n", encoding="utf-8")
        except OSError:
            pass
        print("[WARN] Wrote eula=false to eula.txt; Minecraft requires 'eula=true' before starting.")


def _is_managed_launch_script(content: str, *, is_bat: bool) -> bool:
    if not content:
        return True
    marker = "REM passmyworld-managed" if is_bat else "# passmyworld-managed"
    if marker in content:
        return True
    # Also recognize legacy PassMyWorld wizard scripts so re-running setup updates RAM/JAR cleanly
    return (
        "MIN_RAM" in content
        and "MAX_RAM" in content
        and "-XX:+UseG1GC -jar " in content
        and " nogui" in content
    )


def _ensure_launch_script(server_dir: Path, jar_name: str, min_ram: str, max_ram: str) -> None:
    server_dir.mkdir(parents=True, exist_ok=True)
    clean_jar = str(jar_name or "server.jar").strip() or "server.jar"
    if platform.system() == "Windows":
        bat = server_dir / "start.bat"
        run_bat = server_dir / "run.bat"
        if bat.exists():
            try:
                cur_bat = bat.read_text(encoding="utf-8", errors="replace")
            except OSError:
                cur_bat = ""
            if not _is_managed_launch_script(cur_bat, is_bat=True):
                print("[WARN] Custom start.bat detected; leaving it unchanged (edit start.bat manually if you changed RAM or JAR).")
                return
        elif run_bat.is_file() and not (server_dir / clean_jar).is_file():
            print(f"[INFO] Detected run.bat without {clean_jar}; skipping start.bat so Forge/NeoForge launches via run.bat (set RAM in user_jvm_args.txt).")
            return
        safe_bat_jar = (
            clean_jar.replace("\r", "")
            .replace("\n", "")
            .replace('"', "")
            .replace("&", "")
            .replace("|", "")
            .replace("%", "%%")
        )
        bat.write_text(
            "@echo off\n"
            "REM passmyworld-managed\n"
            "chcp 65001 >nul\n"
            "cd /d \"%~dp0\"\n"
            f"if \"%MIN_RAM%\"==\"\" set \"MIN_RAM={min_ram}\"\n"
            f"if \"%MAX_RAM%\"==\"\" set \"MAX_RAM={max_ram}\"\n"
            f"java -Xms%MIN_RAM% -Xmx%MAX_RAM% -XX:+UseG1GC -jar \"{safe_bat_jar}\" nogui\n",
            encoding="utf-8",
            newline="\r\n",
        )
    else:
        sh = server_dir / "start.sh"
        run_sh = server_dir / "run.sh"
        if sh.exists():
            try:
                cur_sh = sh.read_text(encoding="utf-8", errors="replace")
            except OSError:
                cur_sh = ""
            if not _is_managed_launch_script(cur_sh, is_bat=False):
                print("[WARN] Custom start.sh detected; leaving it unchanged (edit start.sh manually if you changed RAM or JAR).")
                return
        elif run_sh.is_file() and not (server_dir / clean_jar).is_file():
            print(f"[INFO] Detected run.sh without {clean_jar}; skipping start.sh so Forge/NeoForge launches via run.sh (set RAM in user_jvm_args.txt).")
            return
        quoted_jar = shlex.quote(clean_jar)
        sh.write_text(
            "#!/usr/bin/env bash\n"
            "# passmyworld-managed\n"
            "cd \"$(dirname \"$0\")\"\n"
            f"MIN_RAM=\"${{MIN_RAM:-{min_ram}}}\"\n"
            f"MAX_RAM=\"${{MAX_RAM:-{max_ram}}}\"\n"
            f"exec java -Xms\"$MIN_RAM\" -Xmx\"$MAX_RAM\" -XX:+UseG1GC -jar {quoted_jar} nogui\n",
            encoding="utf-8",
        )
        sh.chmod(0o755)


def decode_invite_token(raw_token: str) -> dict[str, Any]:
    tok = str(raw_token or "").strip()
    if tok.startswith("MCHOST-PAIR-v1:"):
        tok = tok[len("MCHOST-PAIR-v1:") :]
    payload = json.loads(base64.urlsafe_b64decode(tok.encode("ascii")).decode("utf-8"))
    if not isinstance(payload, dict) or not payload.get("cluster_secret"):
        raise ValueError("Missing cluster_secret in invite token")
    return payload


def build_invite_token(cfg: dict[str, Any], own: dict[str, Any]) -> str:
    port = int(cfg.get("agent_port") or 7842)
    my_id = cfg["node_id"]
    my_name = cfg["node_name"]
    eps: list[str] = []
    ts = collect_tailscale_info()
    if ts.get("ipv4"):
        eps.append(f"{ts['ipv4']}:{port}")
    lan = get_lan_ipv4()
    if lan and lan != "127.0.0.1" and f"{lan}:{port}" not in eps:
        eps.append(f"{lan}:{port}")

    from utils.cluster_state import (
        effective_cluster_owner,
        ensure_node_keypair,
        normalize_admins_list,
        normalize_member_permissions,
    )
    my_seed, _, my_pub = ensure_node_keypair()

    all_peers = dict(cfg.get("peers") or {})
    all_peers[my_id] = {
        "node_id": my_id,
        "name": my_name,
        "endpoints": eps,
        "port": port,
        "os": cfg.get("os", ""),
        "public_key": my_pub,
    }

    from utils.cloud_sync import fetch_cloud_capabilities, is_presign_mode
    is_presign = is_presign_mode(cfg)
    if not is_presign and cloud_configured(cfg) and str(cfg.get("cloud_auth_mode") or "").strip().lower() != "legacy":
        ok_cap, _, caps = fetch_cloud_capabilities(cfg)
        if ok_cap and caps.get("cloud_presign"):
            is_presign = True
    payload: dict[str, Any] = {
        "v": 3 if is_presign else 2,
        "cluster_id": cfg["cluster_id"],
        "cluster_secret": cfg["cluster_secret"],
        "coordinator_url": cfg.get("coordinator_url", ""),
        "cloud_coordinator_url": cfg.get("cloud_coordinator_url", ""),
        "cloud_auth_mode": "presign" if is_presign else ("legacy" if cloud_configured(cfg) else ""),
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
        "cluster_owner": effective_cluster_owner(cfg) or my_id,
        "admins": normalize_admins_list(cfg.get("admins")) or [my_id],
        "member_permissions": normalize_member_permissions(cfg.get("member_permissions")),
        "peer": {
            "node_id": my_id,
            "name": my_name,
            "endpoints": eps,
            "port": port,
            "public_key": my_pub,
        },
        "all_peers": all_peers,
        "target": {},
    }
    if not is_presign and cloud_configured(cfg):
        payload["cloud_blob_sas_url"] = cfg.get("cloud_blob_sas_url", "")
        payload["cloud_s3_endpoint"] = cfg.get("cloud_s3_endpoint", "")
        payload["cloud_s3_bucket"] = cfg.get("cloud_s3_bucket", "")
        payload["cloud_s3_region"] = cfg.get("cloud_s3_region", "")
        payload["cloud_s3_access_key"] = cfg.get("cloud_s3_access_key", "")
        payload["cloud_s3_secret_key"] = cfg.get("cloud_s3_secret_key", "")
    from utils import ed25519
    payload["invite_grant"] = ed25519.sign_invite_grant(
        my_seed,
        cluster_id=str(cfg["cluster_id"]),
        issuer_id=my_id,
        target_node_id="",
    )
    b64 = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii")
    return f"MCHOST-PAIR-v1:{b64}"


def _print_env_banner() -> dict[str, Any]:
    ts = collect_tailscale_info()
    java_ver = _detect_java_version()
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    print("\n==================================================================")
    print("  passmyworld-cli — Interactive Multi-Host Setup Wizard")
    print("==================================================================")
    print(f"  OS:        {platform.system()} ({platform.machine()})")
    print(f"  Python:    {py_ver}")
    print(f"  Java:      {java_ver}")
    print(f"  Tailscale: {'Connected (' + ts['ipv4'] + ')' if ts.get('connected') else ts.get('backend_state', 'Not installed')}")
    print("==================================================================\n")
    return ts


def run_setup_wizard(
    *,
    role: str = "",
    cluster_name: str = "",
    node_name: str = "",
    node_id: str = "",
    server_path: str = "",
    server_jar: str = "",
    min_ram: str = "",
    max_ram: str = "",
    mc_port: int | None = None,
    voicechat_port: int | None = None,
    cloud_url: str = "",
    cloud_storage: str = "",
    cloud_sas: str = "",
    s3_endpoint: str = "",
    s3_bucket: str = "",
    s3_region: str = "",
    s3_access_key: str = "",
    s3_secret_key: str = "",
    duckdns_domain: str = "",
    duckdns_token: str = "",
    invite_token: str = "",
    allow_console_friends: bool | None = None,
    non_interactive: bool = False,
    ensure_agent_cb=None,
    profile: str = "",
    new_profile: bool = False,
    _rollback_ctx: dict[str, Any] | None = None,
) -> int:
    global _PROMPT_COUNTER
    _PROMPT_COUNTER = 0
    call_kwargs = dict(
        role=role,
        cluster_name=cluster_name,
        node_name=node_name,
        node_id=node_id,
        server_path=server_path,
        server_jar=server_jar,
        min_ram=min_ram,
        max_ram=max_ram,
        mc_port=mc_port,
        voicechat_port=voicechat_port,
        cloud_url=cloud_url,
        cloud_storage=cloud_storage,
        cloud_sas=cloud_sas,
        s3_endpoint=s3_endpoint,
        s3_bucket=s3_bucket,
        s3_region=s3_region,
        s3_access_key=s3_access_key,
        s3_secret_key=s3_secret_key,
        duckdns_domain=duckdns_domain,
        duckdns_token=duckdns_token,
        invite_token=invite_token,
        allow_console_friends=allow_console_friends,
        ensure_agent_cb=ensure_agent_cb,
        profile=profile,
        new_profile=new_profile,
    )
    prev_env_prof = os.environ.get("MC_SERVER_PROFILE")
    prev_active_prof = get_active_profile_name()
    rollback_ctx: dict[str, Any] = {"prev_active_prof": prev_active_prof}
    rc = 1
    try:
        rc = _run_setup_wizard_impl(**call_kwargs, non_interactive=non_interactive, _rollback_ctx=rollback_ctx)
        return rc
    except EOFError:
        if not non_interactive and _PROMPT_COUNTER <= 1:
            print("[INFO] No interactive input available (EOF); running setup with non-interactive defaults.")
            rc = _run_setup_wizard_impl(**call_kwargs, non_interactive=True, _rollback_ctx=rollback_ctx)
            return rc
        print(
            "[FAIL] Setup aborted: stdin reached EOF (no interactive terminal attached). "
            "Re-run inside a terminal or pass '--non-interactive'.",
            file=sys.stderr,
        )
        return 1
    finally:
        if rc != 0:
            if prev_env_prof is None:
                os.environ.pop("MC_SERVER_PROFILE", None)
            else:
                os.environ["MC_SERVER_PROFILE"] = prev_env_prof
            try:
                restore_prof = str(rollback_ctx.get("prev_active_prof") or "")
                cur_active = get_active_profile_name()
                if cur_active != restore_prof:
                    if restore_prof:
                        set_active_profile_name(restore_prof)
                    else:
                        ap_path = get_base_state_dir() / "active_profile.txt"
                        if ap_path.is_file():
                            ap_path.unlink()
            except Exception:
                pass


def _run_setup_wizard_impl(
    *,
    role: str = "",
    cluster_name: str = "",
    node_name: str = "",
    node_id: str = "",
    server_path: str = "",
    server_jar: str = "",
    min_ram: str = "",
    max_ram: str = "",
    mc_port: int | None = None,
    voicechat_port: int | None = None,
    cloud_url: str = "",
    cloud_storage: str = "",
    cloud_sas: str = "",
    s3_endpoint: str = "",
    s3_bucket: str = "",
    s3_region: str = "",
    s3_access_key: str = "",
    s3_secret_key: str = "",
    duckdns_domain: str = "",
    duckdns_token: str = "",
    invite_token: str = "",
    allow_console_friends: bool | None = None,
    non_interactive: bool = False,
    ensure_agent_cb=None,
    profile: str = "",
    new_profile: bool = False,
    _rollback_ctx: dict[str, Any] | None = None,
) -> int:
    if not non_interactive:
        _print_env_banner()

    existing_profiles = list_server_profiles()
    is_new_profile = bool(new_profile)
    explicit_prof = str(profile or "").strip()

    def _unique_new_slug(raw_name: str) -> str:
        base = _slugify_profile(raw_name) or "second-smp"
        cand = base
        idx = 2
        while find_profile(cand) is not None:
            cand = f"{base[:44]}-{idx}"
            idx += 1
        return cand

    def _migrate_legacy_tracked() -> str | None:
        mig_slug = migrate_legacy_root_profile()
        if mig_slug and _rollback_ctx is not None and not _rollback_ctx.get("prev_active_prof"):
            _rollback_ctx["prev_active_prof"] = mig_slug
        return mig_slug

    if explicit_prof:
        _migrate_legacy_tracked()
        is_new_profile = (find_profile(explicit_prof) is None)
        slug = set_active_profile_name(explicit_prof)
        os.environ["MC_SERVER_PROFILE"] = slug
    elif is_new_profile and existing_profiles:
        _migrate_legacy_tracked()
        cand_name = cluster_name or ("new-smp" if non_interactive else _prompt("New server profile name (e.g. skyblock, modded)", "second-smp"))
        slug = set_active_profile_name(_unique_new_slug(cand_name))
        os.environ["MC_SERVER_PROFILE"] = slug
    elif (not non_interactive) and existing_profiles:
        active_now = get_active_profile_name() or existing_profiles[0]["profile"]
        print(f"Detected existing server profile(s): {', '.join(p['profile'] for p in existing_profiles)} (active: {active_now})")
        print("  [1] Update active profile")
        print("  [2] Add as a NEW server profile (keep existing server(s) untouched)")
        p_ch = _prompt("Select [1/2]", "1")
        if p_ch == "2":
            _migrate_legacy_tracked()
            is_new_profile = True
            cand_name = cluster_name or _prompt("New profile name (e.g. skyblock, pixelmon)", "second-smp")
            slug = set_active_profile_name(_unique_new_slug(cand_name))
            os.environ["MC_SERVER_PROFILE"] = slug

    cfg = load_cluster_config()
    if is_new_profile:
        # Start fresh secrets/peers/port so we never inherit another profile's cluster state
        cfg["enabled"] = False
        cfg["cluster_secret"] = ""
        cfg["peers"] = {}
        cfg["cloud_prefix"] = ""
        cfg["duckdns_domain"] = ""
        cfg["duckdns_token"] = ""
        cfg["agent_port"] = allocate_next_agent_port()
        cfg["profile_name"] = get_active_profile_name() or _slugify_profile(cluster_name or "second-smp")

    role = str(role or "").strip().lower()
    if not role:
        if non_interactive:
            role = "join" if invite_token else "host"
        else:
            print("Choose your setup mode:")
            print("  [1] Create a NEW shared Minecraft server cluster (Primary Host / Admin)")
            print("  [2] Join an EXISTING friend's cluster (Paste Invite Token)")
            ch = _prompt("Select [1/2]", "1")
            role = "join" if ch == "2" else "host"
    elif role not in ("host", "join"):
        print(f"[FAIL] Invalid --role '{role}'. Expected 'host' or 'join'.", file=sys.stderr)
        return 1

    default_user = getpass.getuser() or socket.gethostname()

    if role == "join":
        raw_tok = invite_token
        if not raw_tok:
            if non_interactive:
                print("[FAIL] --token is required for --role join", file=sys.stderr)
                return 1
            raw_tok = _prompt("Paste Invite Token (MCHOST-PAIR-v1:...)")
        try:
            payload = decode_invite_token(raw_tok)
        except Exception as e:
            print(f"[FAIL] Invalid invite token: {e}", file=sys.stderr)
            return 1

        cid = str(payload.get("cluster_id") or "my-smp")
        # If user didn't explicitly pick a profile and already has a DIFFERENT cluster configured, auto-create new profile
        if (not explicit_prof) and (not is_new_profile) and existing_profiles:
            cur_cid = str(cfg.get("cluster_id") or "")
            if cfg.get("enabled") and cur_cid and cur_cid != cid:
                _migrate_legacy_tracked()
                new_slug = set_active_profile_name(_unique_new_slug(cid))
                os.environ["MC_SERVER_PROFILE"] = new_slug
                cfg = load_cluster_config()
                cfg["peers"] = {}
                cfg["cloud_prefix"] = ""
                cfg["duckdns_domain"] = ""
                cfg["duckdns_token"] = ""
                cfg["agent_port"] = allocate_next_agent_port()
                cfg["profile_name"] = new_slug
                print(f"[INFO] Preserved existing server(s); joining '{cid}' as new profile '{new_slug}' (agent port {cfg['agent_port']}).")
        peer_obj = payload.get("peer") if isinstance(payload.get("peer"), dict) else {}
        all_peers_obj = payload.get("all_peers") if isinstance(payload.get("all_peers"), dict) else {}
        peers_preview = sorted(set(
            ([str(peer_obj.get("node_id") or "")] if peer_obj.get("node_id") else [])
            + [str(k) for k in all_peers_obj.keys()]
        ))
        has_cloud = bool(
            payload.get("cloud_coordinator_url")
            and (
                str(payload.get("cloud_auth_mode") or "").strip().lower() == "presign"
                or str(payload.get("cloud_storage_type") or "").strip().lower() == "presign"
                or payload.get("cloud_blob_sas_url")
                or (payload.get("cloud_s3_endpoint") and payload.get("cloud_s3_bucket"))
            )
        )
        if not non_interactive:
            print("\n--- Cluster Invite Preview ---")
            print(f"  Cluster ID:   {cid}")
            print(f"  Current Owner:{payload.get('initial_owner_name') or payload.get('initial_owner_id')}")
            print(f"  Known Hosts:  {', '.join(peers_preview) or '1'}")
            print(f"  Cloud Sync:   {'Enabled (Always-On)' if has_cloud else 'P2P Direct Only (Tailscale)'}")
            print()

        target = payload.get("target") or {}
        target_id = str(target.get("node_id") or "").strip()
        existing_member_ids = set(peers_preview)
        if target_id:
            existing_member_ids.discard(target_id)
        if (payload.get("peer") or {}).get("node_id"):
            existing_member_ids.add(str(payload["peer"]["node_id"]).strip())
        if payload.get("initial_owner_id"):
            existing_member_ids.add(str(payload["initial_owner_id"]).strip())
        d_name = node_name or target.get("name") or default_user
        d_id = node_id or target.get("node_id") or generate_default_node_id(d_name)
        if not non_interactive:
            d_name = _prompt("Your display name", d_name)
            while True:
                default_pick = d_id if (node_id or target.get("node_id")) else generate_default_node_id(d_name)
                chosen_id = slugify_id(_prompt("Your unique host ID", default_pick), default_pick)
                if chosen_id in existing_member_ids:
                    print(f"[WARN] Host ID '{chosen_id}' is already used in this cluster; choose a unique ID.")
                    continue
                d_id = chosen_id
                break
        elif d_id in existing_member_ids:
            print(f"[FAIL] Duplicate host ID '{d_id}': another host in this cluster already uses '{d_id}'. Pass --my-id <unique-id>.", file=sys.stderr)
            return 1

        prof_slug_join = str(cfg.get("profile_name") or _slugify_profile(cid))
        default_root = str(suggest_unique_smp_root(cid, exclude_profile=prof_slug_join))
        while True:
            chosen_root = server_path or (default_root if non_interactive else _prompt("Local folder to store Minecraft server & backups", default_root))
            smp_root, server_dir, backups_dir = resolve_server_layout(chosen_root, cluster_slug=slugify_id(cid))
            conflict_j = find_conflicting_server_profile(server_dir, smp_root, exclude_profile=prof_slug_join)
            if conflict_j:
                msg_c = f"Folder '{server_dir}' is already used by profile '{conflict_j}'."
                if non_interactive or server_path:
                    print(f"[FAIL] {msg_c}", file=sys.stderr)
                    return 1
                print(f"[WARN] {msg_c} Choose a different folder.")
                continue
            break
        server_dir.mkdir(parents=True, exist_ok=True)
        backups_dir.mkdir(parents=True, exist_ok=True)

        raw_min = min_ram or (cfg.get("min_ram") or "2G")
        raw_max = max_ram or (cfg.get("max_ram") or "4G")
        if non_interactive or min_ram:
            chosen_min = _validate_ram_spec(raw_min)
            if not chosen_min:
                print(f"[FAIL] Invalid min_ram value: {raw_min!r} (expected e.g. '2G' or '1536M').", file=sys.stderr)
                return 1
        else:
            chosen_min = _prompt_ram("Minimum RAM (-Xms)", str(cfg.get("min_ram") or "2G"))
        if non_interactive or max_ram:
            chosen_max = _validate_ram_spec(raw_max)
            if not chosen_max:
                print(f"[FAIL] Invalid max_ram value: {raw_max!r} (expected e.g. '4G' or '4096M').", file=sys.stderr)
                return 1
        else:
            chosen_max = _prompt_ram("Maximum RAM (-Xmx)", str(cfg.get("max_ram") or "4G"))
        if _ram_to_kb(chosen_min) > _ram_to_kb(chosen_max):
            print(f"[FAIL] min_ram ({chosen_min}) cannot exceed max_ram ({chosen_max}).", file=sys.stderr)
            return 1

        if allow_console_friends is not None:
            allow_con = bool(allow_console_friends)
        elif "default_allow_console" in payload:
            allow_con = bool(payload["default_allow_console"])
        else:
            allow_con = False

        if not str(payload.get("cluster_secret") or "").strip():
            print("[FAIL] Invalid pairing token: missing 'cluster_secret'.", file=sys.stderr)
            return 1

        cfg["enabled"] = True
        cfg["cluster_id"] = cid
        cfg["cluster_secret"] = payload["cluster_secret"]
        cfg["coordinator_url"] = payload.get("coordinator_url") or ""
        cfg["cloud_coordinator_url"] = payload.get("cloud_coordinator_url") or ""
        auth_mode_wiz = str(payload.get("cloud_auth_mode") or "").strip().lower()
        cfg["cloud_auth_mode"] = auth_mode_wiz
        cfg["cloud_storage_type"] = str(payload.get("cloud_storage_type") or "").strip().lower()
        if auth_mode_wiz == "presign":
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
        if payload.get("duckdns_domain") and payload.get("duckdns_token") and auth_mode_wiz != "presign":
            cfg["duckdns_domain"] = str(payload["duckdns_domain"]).strip().lower()
            cfg["duckdns_token"] = str(payload["duckdns_token"]).strip()
        else:
            cfg["duckdns_domain"] = ""
            cfg["duckdns_token"] = ""
        if not cfg.get("profile_name"):
            cfg["profile_name"] = get_active_profile_name() or _slugify_profile(cid)
        prof_slug_j = str(cfg.get("profile_name") or _slugify_profile(cid))
        if not cfg.get("agent_port") or (len(list_server_profiles()) > 1 and int(cfg["agent_port"]) == 7842):
            cfg["agent_port"] = allocate_next_agent_port(exclude_profile=prof_slug_j)
        cfg["node_id"] = d_id
        cfg["node_name"] = d_name
        cfg["smp_root"] = str(smp_root)
        cfg["server_dir"] = str(server_dir)
        cfg["backups_dir"] = str(backups_dir)
        cfg["min_ram"] = chosen_min
        cfg["max_ram"] = chosen_max
        if payload.get("server_jar"):
            raw_jar = str(payload["server_jar"]).strip()
            if not raw_jar or any(ch in raw_jar for ch in ("/", "\\", "\0")) or raw_jar in (".", "..") or Path(raw_jar).name != raw_jar:
                print(f"[FAIL] Unsafe server_jar filename in invite token: {raw_jar!r}", file=sys.stderr)
                return 1
            cfg["server_jar"] = raw_jar
        if payload.get("mc_port") is not None:
            try:
                raw_mc_p = int(payload["mc_port"])
            except (TypeError, ValueError):
                print(f"[FAIL] Invalid mc_port in invite token: {payload.get('mc_port')!r}", file=sys.stderr)
                return 1
            if not (1 <= raw_mc_p <= 65535):
                print(f"[FAIL] Out-of-range mc_port in invite token: {raw_mc_p}", file=sys.stderr)
                return 1
            free_mc_p = allocate_next_mc_port(raw_mc_p, exclude_profile=prof_slug_j)
            if free_mc_p != raw_mc_p:
                print(f"[INFO] Port {raw_mc_p} already assigned to another profile; using local TCP port {free_mc_p} for '{prof_slug_j}'.")
            cfg["mc_port"] = free_mc_p
        if payload.get("voicechat_port") is not None:
            try:
                raw_vc_p = int(payload["voicechat_port"])
            except (TypeError, ValueError):
                print(f"[FAIL] Invalid voicechat_port in invite token: {payload.get('voicechat_port')!r}", file=sys.stderr)
                return 1
            if not (0 <= raw_vc_p <= 65535):
                print(f"[FAIL] Out-of-range voicechat_port in invite token: {raw_vc_p}", file=sys.stderr)
                return 1
            free_vc_p = allocate_next_vc_port(raw_vc_p, exclude_profile=prof_slug_j)
            if free_vc_p != raw_vc_p:
                print(f"[INFO] VoiceChat port {raw_vc_p} already assigned to another profile; using local UDP port {free_vc_p}.")
            cfg["voicechat_port"] = free_vc_p
        prof_slug_j = str(cfg.get("profile_name") or _slugify_profile(cid))
        if os.name != "nt":
            cfg["tmux_session"] = f"mc-{_slugify_profile(prof_slug_j)}"
        sync_local_server_port_files(server_dir, int(cfg.get("mc_port") or 25565), int(cfg.get("voicechat_port") or 0))
        if (server_dir / str(cfg.get("server_jar") or "server.jar")).is_file():
            _ensure_launch_script(server_dir, str(cfg.get("server_jar") or "server.jar"), chosen_min, chosen_max)
        cfg["allow_console"] = allow_con
        cfg["portable_cli"] = True

        cfg["peers"] = {}
        if (payload.get("peer") or {}).get("node_id"):
            merge_remote_peers(cfg, {payload["peer"]["node_id"]: payload["peer"]}, persist=False)
        if isinstance(payload.get("all_peers"), dict):
            merge_remote_peers(cfg, payload["all_peers"], persist=False)
        cfg["peers"].pop(d_id, None)
        from utils.cluster_state import ensure_node_keypair, normalize_admins_list, normalize_member_permissions
        _, _, my_pub = ensure_node_keypair()
        cfg["public_key"] = my_pub
        tok_admins = normalize_admins_list(payload.get("admins"))
        if tok_admins:
            cfg["admins"] = tok_admins
        elif payload.get("initial_owner_id"):
            cfg["admins"] = [str(payload["initial_owner_id"]).strip()]
        elif (payload.get("peer") or {}).get("node_id"):
            cfg["admins"] = [str(payload["peer"]["node_id"]).strip()]
        tok_owner = str(payload.get("cluster_owner") or "").strip()
        if tok_owner:
            cfg["cluster_owner"] = tok_owner
        elif cfg.get("admins"):
            cfg["cluster_owner"] = str(cfg["admins"][0]).strip()
        if isinstance(payload.get("member_permissions"), dict):
            cfg["member_permissions"] = normalize_member_permissions(payload.get("member_permissions"))
        save_cluster_config(cfg)
        try:
            from utils.cluster_state import ensure_server_marker
            ensure_server_marker(cfg)
        except Exception:
            pass

        own = load_ownership(cfg)
        own["cluster_id"] = cid
        own["epoch"] = int(payload.get("epoch") or 1)
        own["owner_id"] = payload.get("initial_owner_id") or ""
        own["owner_name"] = payload.get("initial_owner_name") or own["owner_id"]
        own["mc_state"] = "stopped"
        own["transfer_state"] = "idle"
        save_ownership(own)
        _prompt_eula_if_needed(server_dir, non_interactive=non_interactive)

        if ensure_agent_cb:
            ensure_agent_cb(cfg)

        wiz_port = int(cfg.get("agent_port") or 7842)
        wiz_eps: list[str] = []
        ts_wiz = collect_tailscale_info()
        if ts_wiz.get("ipv4"):
            wiz_eps.append(f"{ts_wiz['ipv4']}:{wiz_port}")
        lan_wiz = get_lan_ipv4()
        if lan_wiz and lan_wiz != "127.0.0.1" and f"{lan_wiz}:{wiz_port}" not in wiz_eps:
            wiz_eps.append(f"{lan_wiz}:{wiz_port}")

        if cloud_configured(cfg):
            inv_grant = payload.get("invite_grant") if isinstance(payload.get("invite_grant"), dict) else None
            ok_reg, msg_reg, _ = register_cloud_peer(
                cfg,
                node_id=d_id,
                node_name=d_name,
                endpoints=wiz_eps,
                port=wiz_port,
                os_name=cfg.get("os", ""),
                invite_grant=inv_grant,
            )
            if not ok_reg:
                print(f"[FAIL] Cloud registration failed: {msg_reg}", file=sys.stderr)
                print("  Ask the Cluster Owner/Admin to generate a fresh invite with 'mcserver pair-init --invite'.", file=sys.stderr)
                return 1
        try:
            from utils.cli_pairing import announce_self_to_peers
            announce_self_to_peers(cfg, my_endpoints=wiz_eps, port=wiz_port)
            cfg = load_cluster_config()
        except Exception:
            pass

        print("\n========== CLUSTER JOINED SUCCESSFULLY ==========")
        print(f"  Cluster:     {cid}")
        print(f"  This Host:   {d_name} ({d_id})")
        print(f"  Server Dir:  {server_dir}")
        print(f"  Known Peers: {', '.join(sorted((cfg.get('peers') or {}).keys())) or 'None'}")
        print("  Next step:   Run 'mcserver status' and then 'mcserver on crossplay' (or 'mcserver on local') when ready!")
        return 0

    # Branch: Create a NEW shared server cluster (host)
    d_cluster = cluster_name or ("" if is_new_profile else cfg.get("cluster_id")) or get_active_profile_name() or "my-smp"
    if not non_interactive and not cluster_name:
        d_cluster = _prompt("Server / SMP Name", d_cluster)
    cid = slugify_id(d_cluster, "my-smp")
    if (not explicit_prof) and (not is_new_profile) and existing_profiles:
        cur_cid = str(cfg.get("cluster_id") or "")
        if cfg.get("enabled") and cur_cid and cur_cid != cid:
            _migrate_legacy_tracked()
            new_slug = set_active_profile_name(_unique_new_slug(cid))
            os.environ["MC_SERVER_PROFILE"] = new_slug
            old_name, old_id = cfg.get("node_name"), cfg.get("node_id")
            cfg = load_cluster_config()
            cfg["peers"] = {}
            cfg["cluster_secret"] = ""
            cfg["agent_port"] = allocate_next_agent_port()
            cfg["profile_name"] = new_slug
            if old_name and not node_name:
                cfg["node_name"] = old_name
            if old_id and not node_id:
                cfg["node_id"] = old_id

    was_enabled = bool(cfg.get("enabled"))
    old_cid = str(cfg.get("cluster_id") or "")
    d_name = node_name or (cfg.get("node_name") if cfg.get("node_name") else default_user)
    if not non_interactive:
        d_name = _prompt("Your display name", d_name)
    d_id = node_id or (cfg.get("node_id") if was_enabled else "") or generate_default_node_id(d_name)
    if not non_interactive:
        d_id = slugify_id(_prompt("Your unique host ID", d_id), d_id)

    already_enabled_same_cluster = bool(was_enabled and old_cid == cid)
    prof_slug_cur = str(explicit_prof or get_active_profile_name() or cfg.get("profile_name") or _slugify_profile(cid))
    default_srv_root = (
        str((cfg.get("smp_root") or cfg.get("server_dir")) if already_enabled_same_cluster else "")
        or str(suggest_unique_smp_root(cid, exclude_profile=prof_slug_cur))
    )
    while True:
        chosen_path = server_path or (default_srv_root if non_interactive else _prompt("Path to your existing Minecraft server folder (or new folder path)", default_srv_root))
        smp_root, server_dir, backups_dir = resolve_server_layout(chosen_path, cluster_slug=slugify_id(cid))
        conflict_c = find_conflicting_server_profile(server_dir, smp_root, exclude_profile=prof_slug_cur)
        if conflict_c:
            msg_c = f"Folder '{server_dir}' is already used by profile '{conflict_c}'."
            if non_interactive or server_path:
                print(f"[FAIL] {msg_c}", file=sys.stderr)
                return 1
            print(f"[WARN] {msg_c} Choose a different folder.")
            continue
        break
    server_dir.mkdir(parents=True, exist_ok=True)
    backups_dir.mkdir(parents=True, exist_ok=True)

    # Auto-discover server jar
    jars = _discover_server_jars(server_dir)
    chosen_jar = server_jar
    if not chosen_jar:
        if already_enabled_same_cluster and cfg.get("server_jar") and non_interactive:
            chosen_jar = str(cfg["server_jar"])
        elif jars:
            def_jar_idx = "1"
            if already_enabled_same_cluster and cfg.get("server_jar"):
                for idx_j, j_it in enumerate(jars[:10], 1):
                    if j_it.name == cfg["server_jar"]:
                        def_jar_idx = str(idx_j)
                        break
            if non_interactive or len(jars) == 1:
                chosen_jar = jars[int(def_jar_idx) - 1].name if def_jar_idx != "1" else jars[0].name
            else:
                print(f"\nFound server JAR file(s) in '{server_dir}':")
                for i, j in enumerate(jars[:10], 1):
                    print(f"  [{i}] {j.name}")
                pick = _prompt(f"Pick server JAR [1-{min(10, len(jars))}] or type filename", def_jar_idx)
                if pick.isdigit() and 1 <= int(pick) <= len(jars):
                    chosen_jar = jars[int(pick) - 1].name
                else:
                    chosen_jar = pick
        else:
            def_jar_txt = str(cfg.get("server_jar") or "server.jar") if already_enabled_same_cluster else "server.jar"
            chosen_jar = def_jar_txt if non_interactive else _prompt("Server JAR filename (e.g. server.jar, paper.jar, fabric-server-launch.jar)", def_jar_txt)

    if not chosen_jar or "/" in chosen_jar or "\\" in chosen_jar or ".." in chosen_jar or not chosen_jar.lower().endswith(".jar"):
        print(f"[FAIL] Invalid server JAR filename: {chosen_jar!r}", file=sys.stderr)
        return 1
    det_mc, det_vc = _read_server_properties_ports(server_dir)
    prof_slug_preview = str(explicit_prof or get_active_profile_name() or cfg.get("profile_name") or cid)
    free_mc = allocate_next_mc_port(det_mc, exclude_profile=prof_slug_preview)
    free_vc = allocate_next_vc_port(det_vc, exclude_profile=prof_slug_preview)
    if mc_port is None and free_mc != det_mc:
        print(f"[INFO] Port {det_mc} already used by another server profile; suggesting free TCP port {free_mc}.")
    if voicechat_port is None and free_vc != det_vc:
        print(f"[INFO] VoiceChat port {det_vc} already used by another server profile; suggesting free UDP port {free_vc}.")
    chosen_mc_port = mc_port if mc_port is not None else (free_mc if non_interactive else _prompt_int("Minecraft TCP port", free_mc, min_val=1, max_val=65535))
    chosen_vc_port = voicechat_port if voicechat_port is not None else (free_vc if non_interactive else _prompt_int("Simple Voice Chat UDP port (0 if unused)", free_vc, min_val=0, max_val=65535))
    if isinstance(chosen_mc_port, bool) or not (1 <= int(chosen_mc_port) <= 65535):
        print(f"[FAIL] Invalid mc_port: {chosen_mc_port!r} (expected 1..65535).", file=sys.stderr)
        return 1
    if isinstance(chosen_vc_port, bool) or not (0 <= int(chosen_vc_port) <= 65535):
        print(f"[FAIL] Invalid voicechat_port: {chosen_vc_port!r} (expected 0..65535).", file=sys.stderr)
        return 1
    def_min = str(cfg.get("min_ram") or "2G") if already_enabled_same_cluster else "2G"
    def_max = str(cfg.get("max_ram") or "4G") if already_enabled_same_cluster else "4G"
    if non_interactive or min_ram:
        chosen_min = _validate_ram_spec(min_ram or def_min)
        if not chosen_min:
            print(f"[FAIL] Invalid min_ram value: {(min_ram or def_min)!r} (expected e.g. '2G' or '1536M').", file=sys.stderr)
            return 1
    else:
        chosen_min = _prompt_ram("Minimum RAM (-Xms)", def_min)
    if non_interactive or max_ram:
        chosen_max = _validate_ram_spec(max_ram or def_max)
        if not chosen_max:
            print(f"[FAIL] Invalid max_ram value: {(max_ram or def_max)!r} (expected e.g. '4G' or '4096M').", file=sys.stderr)
            return 1
    else:
        chosen_max = _prompt_ram("Maximum RAM (-Xmx)", def_max)
    if _ram_to_kb(chosen_min) > _ram_to_kb(chosen_max):
        print(f"[FAIL] min_ram ({chosen_min}) cannot exceed max_ram ({chosen_max}).", file=sys.stderr)
        return 1
    sync_local_server_port_files(server_dir, chosen_mc_port, chosen_vc_port)
    _ensure_launch_script(server_dir, chosen_jar, chosen_min, chosen_max)
    _prompt_eula_if_needed(server_dir, non_interactive=non_interactive)

    if allow_console_friends is not None:
        invite_console = bool(allow_console_friends)
    elif non_interactive:
        invite_console = bool(cfg.get("invite_allow_console", False)) if already_enabled_same_cluster else False
    else:
        invite_console = _prompt_yes_no(
            "Allow invited friends to run 'mcserver console' (admin server commands) on their PC?",
            default_yes=bool(cfg.get("invite_allow_console", False)) if already_enabled_same_cluster else False,
        )

    # Coordination Mode — default from existing cfg so re-running setup preserves Cloud settings cleanly.
    c_url = str(cloud_url or cfg.get("cloud_coordinator_url") or "").strip()
    c_store = str(cloud_storage or cfg.get("cloud_storage_type") or "").strip().lower()
    c_sas = str(cloud_sas or cfg.get("cloud_blob_sas_url") or "").strip()
    c_s3_ep = str(s3_endpoint or cfg.get("cloud_s3_endpoint") or "").strip().rstrip("/")
    c_s3_bk = str(s3_bucket or cfg.get("cloud_s3_bucket") or "").strip().strip("/")
    c_s3_rg = str(s3_region or cfg.get("cloud_s3_region") or "").strip()
    c_s3_ak = str(s3_access_key or cfg.get("cloud_s3_access_key") or "").strip()
    c_s3_sk = str(s3_secret_key or cfg.get("cloud_s3_secret_key") or "").strip()
    has_explicit_cloud_args = bool(cloud_url.strip() or cloud_sas.strip() or s3_endpoint.strip())
    if not non_interactive and not has_explicit_cloud_args:
        has_existing_cloud = bool(
            c_url
            and (
                c_store == "presign"
                or str(cfg.get("cloud_auth_mode") or "").strip().lower() == "presign"
                or c_sas
                or (c_s3_ep and c_s3_bk)
            )
        )
        print("\nCoordination / Sync Mode:")
        print("  [1] P2P Direct via Tailscale (100% Free, zero cloud accounts — current host stays online during handover)")
        print("  [2] Always-On Cloud (Cloudflare Worker + Free S3 B2/R2 or Azure Blob — host even when friends' PCs are OFF!)")
        m_ch = _prompt("Select [1/2]", "2" if has_existing_cloud else "1")
        if m_ch == "2":
            print("\nDeploy 'cloudflare_worker/' with `npx wrangler deploy` & `npx wrangler secret put CLUSTER_SECRET`.")
            c_url = _prompt("Cloudflare Worker URL (e.g. https://mc-host-coordinator.yourname.workers.dev)", c_url)
            print("\nCloud File Storage Backend:")
            print("  [1] Azure Blob Container SAS URL (legacy shared SAS)")
            print("  [2] Free S3 Storage — Backblaze B2 / Cloudflare R2 (legacy shared keys)")
            print("  [3] Worker-Issued Presigned URLs (Recommended — storage keys stay on Cloudflare Worker)")
            def_st_ch = "3" if (c_store == "presign" or str(cfg.get("cloud_auth_mode") or "") == "presign") else ("2" if (c_store == "s3" or (c_s3_ep and not c_sas)) else "1")
            st_ch = _prompt("Select storage [1/2/3]", def_st_ch)
            if st_ch == "3":
                c_store = "presign"
                c_sas = ""
                c_s3_ep = ""
                c_s3_bk = ""
                c_s3_rg = ""
                c_s3_ak = ""
                c_s3_sk = ""
            elif st_ch == "2":
                from utils.s3_client import infer_s3_region
                c_store = "s3"
                c_sas = ""
                c_s3_ep = _prompt("S3 Endpoint URL (e.g. https://s3.us-west-004.backblazeb2.com or https://<id>.r2.cloudflarestorage.com)", c_s3_ep).rstrip("/")
                c_s3_bk = _prompt("S3 Bucket Name", c_s3_bk).strip("/")
                def_rg = infer_s3_region(c_s3_ep, c_s3_rg)
                c_s3_rg = _prompt("S3 Region", def_rg)
                c_s3_ak = _prompt("S3 Access Key ID", c_s3_ak)
                c_s3_sk = _prompt("S3 Secret Access Key", c_s3_sk)
            else:
                c_store = "azure"
                c_s3_ep = ""
                c_s3_bk = ""
                c_s3_rg = ""
                c_s3_ak = ""
                c_s3_sk = ""
                c_sas = _prompt("Azure Blob Container SAS URL (rcwl permissions)", c_sas)
        elif m_ch == "1":
            c_url = ""
            c_store = ""
            c_sas = ""
            c_s3_ep = ""
            c_s3_bk = ""
            c_s3_rg = ""
            c_s3_ak = ""
            c_s3_sk = ""
    if c_store == "presign":
        c_sas = ""
        c_s3_ep = ""
        c_s3_bk = ""
        c_s3_rg = ""
        c_s3_ak = ""
        c_s3_sk = ""
    elif c_s3_ep and not c_store:
        c_store = "s3"
    elif c_sas and not c_store:
        c_store = "azure"

    dd_dom = str(duckdns_domain or cfg.get("duckdns_domain") or "").strip().lower()
    dd_tok = str(duckdns_token or cfg.get("duckdns_token") or "").strip()
    if dd_dom:
        from utils.providers_win import normalize_duckdns_domain
        _, full_dd = normalize_duckdns_domain(dd_dom)
        dd_dom = full_dd

    secret = cfg.get("cluster_secret") or generate_cluster_secret()
    cfg["enabled"] = True
    cfg["cluster_id"] = cid
    cfg["cluster_secret"] = secret
    cfg["cloud_coordinator_url"] = c_url.rstrip("/")
    cfg["cloud_storage_type"] = c_store
    cfg["cloud_auth_mode"] = (
        "presign"
        if c_store == "presign"
        else ("legacy" if (c_url and (c_sas or (c_s3_ep and c_s3_bk))) else "")
    )
    cfg["cloud_blob_sas_url"] = c_sas
    cfg["cloud_s3_endpoint"] = c_s3_ep
    cfg["cloud_s3_bucket"] = c_s3_bk
    cfg["cloud_s3_region"] = c_s3_rg
    cfg["cloud_s3_access_key"] = c_s3_ak
    cfg["cloud_s3_secret_key"] = c_s3_sk
    cfg["duckdns_domain"] = dd_dom if (dd_dom and dd_tok) else ""
    cfg["duckdns_token"] = dd_tok if (dd_dom and dd_tok) else ""
    prof_slug = str(explicit_prof or get_active_profile_name() or cfg.get("profile_name") or cid)
    cfg["profile_name"] = prof_slug
    if os.name != "nt":
        cfg["tmux_session"] = f"mc-{_slugify_profile(prof_slug)}"
    if not cfg.get("cloud_prefix"):
        shared_with = (
            find_shared_s3_bucket(c_s3_ep, c_s3_bk, exclude_profile=prof_slug)
            if (c_store == "s3" and c_s3_ep and c_s3_bk)
            else find_shared_azure_container(c_sas, exclude_profile=prof_slug)
        )
        if shared_with:
            cfg["cloud_prefix"] = f"clusters/{cid}"
            print(f"[INFO] Cloud storage container/bucket is shared with '{shared_with}' — isolated prefix set to '{cfg['cloud_prefix']}/'.")
    cfg["node_id"] = d_id
    cfg["node_name"] = d_name
    cfg["smp_root"] = str(smp_root)
    cfg["server_dir"] = str(server_dir)
    cfg["backups_dir"] = str(backups_dir)
    cfg["server_jar"] = chosen_jar
    cfg["mc_port"] = chosen_mc_port
    cfg["voicechat_port"] = chosen_vc_port
    cfg["min_ram"] = chosen_min
    cfg["max_ram"] = chosen_max
    from utils.cluster_state import ensure_node_keypair, normalize_admins_list
    _, _, my_pub = ensure_node_keypair()
    cfg["public_key"] = my_pub
    if already_enabled_same_cluster:
        cfg["allow_console"] = bool(cfg.get("allow_console", False))
        if not normalize_admins_list(cfg.get("admins")):
            cfg["admins"] = [d_id]
        if not str(cfg.get("cluster_owner") or "").strip():
            cfg["cluster_owner"] = str(cfg["admins"][0]).strip()
    else:
        cfg["allow_console"] = True  # Primary host keeps console enabled
        cfg["cluster_owner"] = d_id
        cfg["admins"] = [d_id]
        cfg["member_permissions"] = {}
    cfg["invite_allow_console"] = invite_console
    cfg["portable_cli"] = True
    cfg["peers"] = dict(cfg.get("peers") or {})
    save_cluster_config(cfg)
    try:
        from utils.cluster_state import ensure_server_marker
        ensure_server_marker(cfg)
    except Exception:
        pass

    own = load_ownership(cfg)
    own["cluster_id"] = cid
    if not already_enabled_same_cluster:
        own["owner_id"] = d_id
        own["owner_name"] = d_name
        own["mc_state"] = "stopped"
        own["transfer_state"] = "idle"
        save_ownership(own)
    elif not own.get("owner_id"):
        own["owner_id"] = d_id
        own["owner_name"] = d_name
        save_ownership(own)

    if ensure_agent_cb:
        ensure_agent_cb(cfg)

    if cloud_configured(cfg):
        ok_reg_h, msg_reg_h, _ = register_cloud_peer(cfg, node_id=d_id, node_name=d_name)
        if not ok_reg_h:
            print(f"[WARN] Could not register primary host on Cloud Worker: {msg_reg_h}", file=sys.stderr)
        if not non_interactive and any(server_dir.glob("*.jar")) and _prompt_yes_no("Upload/seed existing server files to Cloud right now?", default_yes=False):
            ok_push_h, msg_push_h, _ = push_server_to_cloud(cfg, progress_cb=lambda pct, msg: print(f"  [{pct:3d}%] {msg}", flush=True))
            if not ok_push_h:
                print(f"[WARN] Initial Cloud upload failed: {msg_push_h}", file=sys.stderr)

    token = build_invite_token(cfg, own)
    print("\n========== SETUP COMPLETE! ==========")
    print(f"  Cluster ID:   {cid}")
    print(f"  Host:         {d_name} ({d_id})")
    print(f"  Server Dir:   {server_dir} (jar: {chosen_jar})")
    print(f"  Backups Dir:  {backups_dir}")
    print(f"  Mode:         {'Always-On Cloud + P2P' if cloud_configured(cfg) else 'P2P Direct via Tailscale'}")
    if cloud_configured(cfg):
        print("\n  [Cloudflare Secret] Ensure this secret is set on your Worker (`npx wrangler secret put CLUSTER_SECRET`):")
        print(f"    (Stored locally in cluster_config.json -> 'cluster_secret')")
        print("    Sharing one Worker across multiple servers? Set CLUSTER_SECRETS JSON mapping {\"<cluster_id>\": \"<secret>\", ...}.")
    print("\n  Share this Invite Token (via private DM) with any friend:")
    print(f'    mcserver pair-join "{token}"')
    if not (cfg.get("duckdns_domain") and cfg.get("duckdns_token")):
        print("  Tip: Want a constant address? Run: mcserver domain set <name.duckdns.org> <token>")
    print("\n  Try now:  mcserver status   |   mcserver on crossplay   |   mcserver off")
    return 0
