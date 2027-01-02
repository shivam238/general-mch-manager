from __future__ import annotations

import hashlib
import hmac
import json
import os
import platform
import re
import secrets
import shutil
import socket
import threading
import time
import uuid
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlparse

try:
    import requests
except ImportError:
    requests = None

if os.name == "nt":
    import msvcrt
else:
    import fcntl


DEFAULT_CLUSTER_ID = "my-smp"
DEFAULT_SMP_NAME = "my_mc_server"
DEFAULT_SERVER_SUBDIR = "server"
DEFAULT_BACKUPS_SUBDIR = "backups"
DEFAULT_SERVER_JAR = "server.jar"
DEFAULT_TMUX_SESSION = ""
DEFAULT_AGENT_PORT = 7842
HMAC_WINDOW_SECONDS = 120
LOCAL_TOKEN_HEADER = "X-MC-Local-Token"
LOCAL_TOKEN_FILENAME = ".mc-local-token"
NODE_KEYPAIR_FILENAME = "node_ed25519.json"
NODE_PUBKEY_HEADER = "X-MC-Node-PubKey"
NODE_SIG_HEADER = "X-MC-Node-Sig"
NODE_ID_HEADER = "X-MC-Node-Id"
NODE_TS_HEADER = "X-MC-Node-Ts"
NODE_NONCE_HEADER = "X-MC-Node-Nonce"
MAX_CACHED_NONCES = 4096

_LOCAL_TOKEN_LOCK = threading.Lock()
_KEYPAIR_LOCK = threading.Lock()
_NONCE_LOCK = threading.Lock()
_CONFIG_MERGE_LOCK = threading.Lock()
_USED_NONCES: dict[tuple[str, str], float] = {}


def _slugify_profile(name: str, fallback: str = "default") -> str:
    s = re.sub(r"[^a-zA-Z0-9_-]+", "-", str(name or "").strip().lower()).strip("-_")
    return (s[:48] or fallback)


def get_base_state_dir() -> Path:
    """Root state directory containing legacy config or `profiles/<slug>/` multi-server stores."""
    base_override = os.environ.get("MC_BASE_STATE_DIR", "").strip()
    if base_override:
        p = Path(base_override).expanduser()
        p.mkdir(parents=True, exist_ok=True)
        return p
    override = os.environ.get("MC_CLUSTER_STATE_DIR", "").strip()
    if override:
        p = Path(override).expanduser()
    elif os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local"))
        p = base / "mc-host-manager"
    else:
        base = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state"))
        p = base / "mc-host-manager"
    p.mkdir(parents=True, exist_ok=True)
    return p


def active_profile_file() -> Path:
    return get_base_state_dir() / "active_profile.txt"


def profiles_root_dir() -> Path:
    return get_base_state_dir() / "profiles"


def get_active_profile_name() -> str:
    env_prof = os.environ.get("MC_SERVER_PROFILE", "").strip()
    if env_prof:
        return _slugify_profile(env_prof, env_prof)
    ap = active_profile_file()
    if ap.is_file():
        try:
            val = ap.read_text(encoding="utf-8", errors="replace").strip()
            if val:
                return val
        except OSError:
            pass
    return ""


def set_active_profile_name(profile: str) -> str:
    slug = _slugify_profile(profile)
    ap = active_profile_file()
    ap.parent.mkdir(parents=True, exist_ok=True)
    tmp = ap.with_name(f".{ap.name}.{os.getpid()}.tmp")
    tmp.write_text(slug + "\n", encoding="utf-8")
    os.replace(tmp, ap)
    return slug


def get_cluster_state_dir(profile: str | None = None) -> Path:
    base = get_base_state_dir()
    if profile is not None:
        slug = _slugify_profile(profile) if str(profile).strip() else ""
    else:
        env_prof = os.environ.get("MC_SERVER_PROFILE", "").strip()
        if env_prof:
            slug = _slugify_profile(env_prof)
        elif os.environ.get("MC_CLUSTER_STATE_DIR", "").strip() and not active_profile_file().is_file():
            return base
        elif os.environ.get("MC_AGENT_PINNED_PROFILE", "").strip():
            pinned_prof = _slugify_profile(os.environ.get("MC_AGENT_PINNED_PROFILE", ""), "")
            if (base / "cluster_config.json").is_file():
                return base
            if pinned_prof and (profiles_root_dir() / pinned_prof / "cluster_config.json").is_file():
                return profiles_root_dir() / pinned_prof
            slug = pinned_prof or get_active_profile_name()
        else:
            slug = get_active_profile_name()

    if slug:
        p = profiles_root_dir() / slug
        p.mkdir(parents=True, exist_ok=True)
        return p
    return base


def migrate_legacy_root_profile() -> str | None:
    """If a legacy root cluster_config.json exists, promote it cleanly into `profiles/<cluster_id>/`."""
    base = get_base_state_dir()
    root_cfg = base / "cluster_config.json"
    if not root_cfg.is_file():
        return None
    raw = _read_json(root_cfg)
    slug = _slugify_profile(str(raw.get("profile_name") or raw.get("cluster_id") or DEFAULT_CLUSTER_ID))
    prof_dir = profiles_root_dir() / slug
    prof_dir.mkdir(parents=True, exist_ok=True)

    for fname in ("cluster_config.json", "cluster_ownership.json", "cluster.lock", LOCAL_TOKEN_FILENAME, NODE_KEYPAIR_FILENAME):
        src = base / fname
        dst = prof_dir / fname
        if src.is_file():
            if not dst.exists():
                shutil.move(str(src), str(dst))
            elif fname == "cluster.lock":
                src.unlink(missing_ok=True)

    migrated = _read_json(prof_dir / "cluster_config.json")
    if migrated and not migrated.get("profile_name"):
        migrated["profile_name"] = slug
        _atomic_write_json(prof_dir / "cluster_config.json", migrated)

    if not get_active_profile_name():
        set_active_profile_name(slug)
    return slug


def _read_config_from_dir(state_dir: Path) -> dict[str, Any]:
    return _read_json(state_dir / "cluster_config.json")


def list_server_profiles() -> list[dict[str, Any]]:
    """List all configured server profiles (including legacy un-migrated root profile if present)."""
    base = get_base_state_dir()
    active = get_active_profile_name()
    out: list[dict[str, Any]] = []

    root_cfg_file = base / "cluster_config.json"
    if root_cfg_file.is_file():
        raw = _read_config_from_dir(base)
        slug = _slugify_profile(str(raw.get("profile_name") or raw.get("cluster_id") or DEFAULT_CLUSTER_ID))
        out.append({
            "profile": slug,
            "legacy_root": True,
            "state_dir": str(base),
            "active": (not active or active == slug),
            "config": raw,
            "ownership": _read_json(base / "cluster_ownership.json"),
        })

    pr = profiles_root_dir()
    if pr.is_dir():
        for sub in sorted(pr.iterdir()):
            if not sub.is_dir() or not (sub / "cluster_config.json").is_file():
                continue
            raw = _read_config_from_dir(sub)
            slug = sub.name
            out.append({
                "profile": slug,
                "legacy_root": False,
                "state_dir": str(sub),
                "active": (active == slug),
                "config": raw,
                "ownership": _read_json(sub / "cluster_ownership.json"),
            })
    return out


def find_profile(name: str) -> dict[str, Any] | None:
    target = str(name or "").strip().lower()
    target_slug = _slugify_profile(target, "")
    for item in list_server_profiles():
        cid = str((item.get("config") or {}).get("cluster_id") or "").lower()
        if item["profile"].lower() == target or item["profile"].lower() == target_slug or (cid and cid == target):
            return item
    return None


def select_server_profile(name: str) -> tuple[bool, str, dict[str, Any] | None]:
    migrate_legacy_root_profile()
    hit = find_profile(name)
    if not hit:
        return False, f"Server profile '{name}' not found. Run 'mcserver servers' to list profiles.", None
    slug = set_active_profile_name(hit["profile"])
    os.environ["MC_SERVER_PROFILE"] = slug
    return True, f"Switched active server profile to '{slug}'", load_cluster_config()


def _other_profile_ports(key: str, *, exclude_profile: str = "") -> set[int]:
    used: set[int] = set()
    excl_slug = _slugify_profile(exclude_profile, "") if exclude_profile else ""
    for item in list_server_profiles():
        if excl_slug and item["profile"] == excl_slug:
            continue
        raw_val = (item.get("config") or {}).get(key)
        if raw_val is not None and str(raw_val).strip():
            try:
                val = int(raw_val)
                if val > 0:
                    used.add(val)
            except (TypeError, ValueError):
                pass
    return used


def allocate_next_agent_port(start_port: int = DEFAULT_AGENT_PORT, *, exclude_profile: str = "") -> int:
    used = _other_profile_ports("agent_port", exclude_profile=exclude_profile)
    cand = max(1024, int(start_port))
    while cand < 65000:
        if cand not in used:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.15)
                if s.connect_ex(("127.0.0.1", cand)) != 0:
                    return cand
        cand += 1
    return start_port


def allocate_next_mc_port(start_port: int = 25565, *, exclude_profile: str = "") -> int:
    used = _other_profile_ports("mc_port", exclude_profile=exclude_profile)
    cand = max(1024, int(start_port or 25565))
    while cand < 65000:
        if cand not in used:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.15)
                if s.connect_ex(("127.0.0.1", cand)) != 0:
                    return cand
        cand += 1
    return start_port


def _is_udp_port_free(port: int) -> bool:
    for bind_host in ("0.0.0.0", "127.0.0.1"):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                try:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                except OSError:
                    pass
            try:
                s.bind((bind_host, int(port)))
            except OSError:
                return False
    return True


def allocate_next_vc_port(start_port: int = 24454, *, exclude_profile: str = "") -> int:
    base = int(start_port or 0)
    if base <= 0:
        return 0
    used = _other_profile_ports("voicechat_port", exclude_profile=exclude_profile)
    cand = max(1024, base)
    while cand < 65000:
        if cand not in used and _is_udp_port_free(cand):
            return cand
        cand += 1
    return base


def _update_properties_port(prop_path: Path, key: str, port: int) -> bool:
    """Update a numeric `key=port` line in a .properties file only when it differs."""
    if not prop_path.is_file():
        return False
    lines = prop_path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
    target = f"{key}={int(port)}"
    out: list[str] = []
    found = False
    changed = False
    for line in lines:
        stripped = line.lstrip()
        if not stripped.startswith("#") and "=" in line:
            k_part, v_part = line.split("=", 1)
            if k_part.strip() == key:
                found = True
                eol = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
                if v_part.strip() != str(int(port)):
                    changed = True
                    out.append(target + eol)
                else:
                    out.append(line)
                continue
        out.append(line)
    if not found:
        if out and not out[-1].endswith(("\n", "\r")):
            out.append("\n")
        out.append(target + "\n")
        changed = True
    if changed:
        prop_path.write_text("".join(out), encoding="utf-8")
    return changed


def sync_local_server_port_files(server_dir: str | Path, mc_port: int, voicechat_port: int = 0) -> bool:
    """Ensure local server.properties and VoiceChat config match this profile's allocated ports."""
    srv_p = Path(server_dir).expanduser()
    changed = False
    if mc_port > 0:
        changed |= _update_properties_port(srv_p / "server.properties", "server-port", int(mc_port))
    if voicechat_port > 0:
        vc_prop = srv_p / "config" / "voicechat" / "voicechat-server.properties"
        changed |= _update_properties_port(vc_prop, "port", int(voicechat_port))
    return changed


def find_shared_s3_bucket(endpoint: str, bucket: str, *, exclude_profile: str = "") -> str | None:
    ep_clean = str(endpoint or "").strip().rstrip("/").lower()
    bk_clean = str(bucket or "").strip().strip("/").lower()
    if not ep_clean or not bk_clean:
        return None
    excl_slug = _slugify_profile(exclude_profile, "") if exclude_profile else ""
    for item in list_server_profiles():
        if excl_slug and item["profile"] == excl_slug:
            continue
        oc = item.get("config") or {}
        o_ep = str(oc.get("cloud_s3_endpoint") or "").strip().rstrip("/").lower()
        o_bk = str(oc.get("cloud_s3_bucket") or "").strip().strip("/").lower()
        if o_ep == ep_clean and o_bk == bk_clean:
            return item["profile"]
    return None


def find_shared_azure_container(sas_url: str, *, exclude_profile: str = "") -> str | None:
    raw = str(sas_url or "").strip()
    if not raw:
        return None
    parsed = urlparse(raw)
    key = (parsed.netloc.lower(), parsed.path.rstrip("/"))
    if not key[0]:
        return None
    excl_slug = _slugify_profile(exclude_profile, "") if exclude_profile else ""
    for item in list_server_profiles():
        if excl_slug and item["profile"] == excl_slug:
            continue
        other_sas = str((item.get("config") or {}).get("cloud_blob_sas_url") or "").strip()
        if not other_sas:
            continue
        op = urlparse(other_sas)
        if (op.netloc.lower(), op.path.rstrip("/")) == key:
            return item["profile"]
    return None


def remove_server_profile(name: str, *, running_check_fn=None) -> tuple[bool, str]:
    migrate_legacy_root_profile()
    hit = find_profile(name)
    if not hit:
        return False, f"Server profile '{name}' not found."
    cfg = hit.get("config") or {}
    if running_check_fn and running_check_fn(cfg):
        return False, f"Minecraft is currently running on profile '{hit['profile']}'. Stop it first ('mcserver --server {hit['profile']} off')."

    prof_dir = Path(hit["state_dir"])
    if prof_dir == get_base_state_dir():
        for fname in ("cluster_config.json", "cluster_ownership.json", "cluster.lock", LOCAL_TOKEN_FILENAME, NODE_KEYPAIR_FILENAME):
            (prof_dir / fname).unlink(missing_ok=True)
    else:
        shutil.rmtree(prof_dir, ignore_errors=True)

    rem = list_server_profiles()
    if get_active_profile_name() == hit["profile"]:
        if rem:
            set_active_profile_name(rem[0]["profile"])
        else:
            active_profile_file().unlink(missing_ok=True)
    return True, f"Removed profile '{hit['profile']}' (Minecraft server/world files preserved on disk)."


def cluster_config_path() -> Path:
    return get_cluster_state_dir() / "cluster_config.json"


def cluster_ownership_path() -> Path:
    return get_cluster_state_dir() / "cluster_ownership.json"


def cluster_lock_path() -> Path:
    return get_cluster_state_dir() / "cluster.lock"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


DEFAULT_RESTRICTED_CONSOLE_COMMANDS = ("list", "say")
_CONSOLE_CHAIN_RE = re.compile(r"[;\r\n\0|`]|&&|\|\||\$\(|[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")


def is_console_allowed(cfg: dict[str, Any]) -> bool:
    """Block full console access by default on Windows hosts unless explicitly enabled in cluster_config."""
    if "allow_console" in cfg:
        return bool(cfg.get("allow_console"))
    return platform.system() != "Windows"


def normalize_console_command(cmd: str) -> tuple[bool, str, str]:
    """Validate and normalize a Minecraft console command, returning (ok, base_verb, clean_cmd)."""
    if not isinstance(cmd, str):
        return False, "", ""
    raw = cmd.strip()
    if not raw or len(raw) > 300 or _CONSOLE_CHAIN_RE.search(raw):
        return False, "", ""
    clean = raw.lstrip("/").strip()
    if not clean:
        return False, "", ""
    first_tok = clean.split(None, 1)[0].lower()
    if ":" in first_tok:
        first_tok = first_tok.split(":", 1)[1]
    if not first_tok or not re.match(r"^[a-z0-9_-]+$", first_tok):
        return False, "", ""
    return True, first_tok, clean


def is_console_command_allowed(cfg: dict[str, Any], cmd: str) -> tuple[bool, str]:
    """Check whether cmd is permitted under full, restricted, or disabled console policy."""
    ok_fmt, verb, _clean = normalize_console_command(cmd)
    if not ok_fmt:
        return False, "Invalid command or disallowed shell/chaining characters"
    mode = str(cfg.get("console_mode") or "").strip().lower()
    if mode == "disabled":
        return False, "Console access is disabled by cluster policy."
    if mode == "restricted":
        raw_allow = cfg.get("console_allowlist")
        if isinstance(raw_allow, list) and raw_allow:
            allowed = {str(x).strip().lower().lstrip("/") for x in raw_allow if str(x).strip()}
        else:
            allowed = set(DEFAULT_RESTRICTED_CONSOLE_COMMANDS)
        if verb in allowed:
            return True, "OK"
        return False, f"Command '{verb}' is denied in restricted console mode (allowed: {', '.join(sorted(allowed))})."
    if is_console_allowed(cfg):
        return True, "OK"
    return False, "Console access is disabled on this host."


_STATE_WRITE_LOCK = threading.RLock()


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:8]}.tmp")
    raw = json.dumps(data, ensure_ascii=False, indent=2)
    try:
        with _STATE_WRITE_LOCK:
            if os.name != "nt":
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                fh_ctx = os.fdopen(fd, "w", encoding="utf-8")
            else:
                fh_ctx = open(tmp, "w", encoding="utf-8")
            with fh_ctx as fh:
                fh.write(raw)
                fh.flush()
                os.fsync(fh.fileno())
            if os.name != "nt":
                try:
                    os.chmod(tmp, 0o600)
                except OSError:
                    pass
            for attempt in range(5):
                try:
                    os.replace(tmp, path)
                    break
                except PermissionError:
                    if os.name == "nt" and attempt < 4:
                        time.sleep(0.02)
                        continue
                    raise
    finally:
        tmp.unlink(missing_ok=True)


class CorruptStateError(RuntimeError):
    """Raised when an existing cluster state or configuration JSON file cannot be parsed."""


def _safe_int(val: Any, default: int) -> int:
    if val is None or isinstance(val, bool):
        return default
    s = str(val).strip()
    if not s:
        return default
    try:
        return int(s)
    except (TypeError, ValueError):
        return default


def _read_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig", errors="replace"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _read_json_strict(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        raw_text = path.read_text(encoding="utf-8-sig")
    except Exception as exc:
        raise CorruptStateError(f"Cannot read state file {path}: {exc}") from exc
    if not raw_text.strip():
        raise CorruptStateError(f"Empty/corrupt JSON state file: {path}")
    try:
        data = json.loads(raw_text)
    except Exception as exc:
        raise CorruptStateError(f"Corrupt JSON in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise CorruptStateError(f"Invalid JSON structure (expected object) in {path}")
    return data


@contextmanager
def cluster_mutex(timeout_seconds: float = 10.0) -> Iterator[None]:
    """Cross-platform OS-level exclusive mutex for local cluster operations."""
    lp = cluster_lock_path()
    lp.parent.mkdir(parents=True, exist_ok=True)
    fh = open(lp, "a+", encoding="utf-8")
    deadline = time.monotonic() + max(0.5, float(timeout_seconds))
    acquired = False
    try:
        while True:
            try:
                if os.name == "nt":
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except (OSError, BlockingIOError):
                if time.monotonic() >= deadline:
                    raise TimeoutError("Another mcserver cluster/handover operation is currently in progress.")
                time.sleep(0.1)
        yield
    finally:
        if acquired:
            try:
                if os.name == "nt":
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
        fh.close()


def default_smp_root() -> Path:
    return Path.home() / "Games" / "minecraft" / DEFAULT_SMP_NAME


def generate_default_node_id(name_hint: str = "", *, os_tag: str = "") -> str:
    raw = str(name_hint or socket.gethostname() or "host").strip().lower().split(".")[0]
    slug = _slugify_profile(raw) if raw else "host"
    os_part = os_tag or ("win11" if os.name == "nt" else "linux")
    return f"{slug}-{os_part}-{secrets.token_hex(2)}"


def load_cluster_config() -> dict[str, Any]:
    raw = _read_json_strict(cluster_config_path())
    root = Path(raw.get("smp_root") or default_smp_root()).expanduser()
    server_dir = Path(raw.get("server_dir") or (root / DEFAULT_SERVER_SUBDIR)).expanduser()
    backups_dir = Path(raw.get("backups_dir") or (root / DEFAULT_BACKUPS_SUBDIR)).expanduser()
    hostname = socket.gethostname()
    default_node_id = generate_default_node_id(hostname)
    prof_nm = str(raw.get("profile_name") or get_active_profile_name() or "")
    default_tmux = (f"mc-{_slugify_profile(prof_nm)}" if prof_nm else DEFAULT_TMUX_SESSION) if os.name != "nt" else ""
    raw_vc = raw.get("voicechat_port")
    if raw_vc is not None and str(raw_vc).strip() == "0":
        vc_port = 0
    else:
        vc_port = _safe_int(raw_vc, 24454)
    from utils.wake_proxy import normalize_wake_providers
    cfg: dict[str, Any] = {
        "enabled": bool(raw.get("enabled", False)),
        "profile_name": prof_nm,
        "cluster_id": str(raw.get("cluster_id") or DEFAULT_CLUSTER_ID),
        "node_id": str(raw.get("node_id") or default_node_id),
        "node_name": str(raw.get("node_name") or hostname),
        "os": "windows" if os.name == "nt" else "linux",
        "smp_root": str(root),
        "server_dir": str(server_dir),
        "backups_dir": str(backups_dir),
        "server_jar": str(raw.get("server_jar") or DEFAULT_SERVER_JAR),
        "tmux_session": str(raw.get("tmux_session") or default_tmux),
        "mc_port": _safe_int(raw.get("mc_port"), 25565),
        "voicechat_port": vc_port,
        "agent_port": _safe_int(raw.get("agent_port"), DEFAULT_AGENT_PORT),
        "cluster_secret": str(raw.get("cluster_secret") or ""),
        "coordinator_url": str(raw.get("coordinator_url") or ""),
        "cloud_coordinator_url": str(raw.get("cloud_coordinator_url") or ""),
        "cloud_storage_type": str(raw.get("cloud_storage_type") or "").strip().lower(),
        "cloud_auth_mode": str(raw.get("cloud_auth_mode") or "").strip().lower(),
        "cloud_blob_sas_url": str(raw.get("cloud_blob_sas_url") or ""),
        "cloud_s3_endpoint": str(raw.get("cloud_s3_endpoint") or "").strip().rstrip("/"),
        "cloud_s3_bucket": str(raw.get("cloud_s3_bucket") or "").strip().strip("/"),
        "cloud_s3_region": str(raw.get("cloud_s3_region") or "").strip(),
        "cloud_s3_access_key": str(raw.get("cloud_s3_access_key") or "").strip(),
        "cloud_s3_secret_key": str(raw.get("cloud_s3_secret_key") or "").strip(),
        "cloud_prefix": str(raw.get("cloud_prefix") or "").strip().strip("/"),
        "duckdns_domain": str(raw.get("duckdns_domain") or "").strip().lower(),
        "duckdns_token": str(raw.get("duckdns_token") or "").strip(),
        "java_bin": str(raw.get("java_bin") or ""),
        "min_ram": str(raw.get("min_ram") or "1536M"),
        "max_ram": str(raw.get("max_ram") or "3584M"),
        "startup_timeout_seconds": raw.get("startup_timeout_seconds"),
        "server_uid": str(raw.get("server_uid") or "").strip(),
        "backup_retention": _safe_int(raw.get("backup_retention"), 10),
        "pre_sync_backup": str(raw.get("pre_sync_backup") or "delta"),
        "auto_sync_offline_changes": bool(raw.get("auto_sync_offline_changes", True)),
        "wake_on_join": bool(raw.get("wake_on_join", False)),
        "wake_mode": str(raw.get("wake_mode") or "local").strip().lower() if str(raw.get("wake_mode") or "").strip().lower() in ("local", "crossplay") else "local",
        "wake_providers": normalize_wake_providers(raw.get("wake_providers"), warn=True),
        "wake_cooldown_seconds": max(15, min(600, _safe_int(raw.get("wake_cooldown_seconds"), 90))),
        "wake_auto_connect": bool(raw.get("wake_auto_connect", True)),
        "wake_notify": bool(raw.get("wake_notify", True)),
        "idle_shutdown_enabled": bool(raw.get("idle_shutdown_enabled", True)),
        "idle_shutdown_minutes": max(1, min(1440, _safe_int(raw.get("idle_shutdown_minutes"), 5))),
        "shutdown_guard_enabled": bool(raw.get("shutdown_guard_enabled", True)),
        "allow_console": bool(raw["allow_console"]) if "allow_console" in raw else (platform.system() != "Windows"),
        "invite_allow_console": bool(raw.get("invite_allow_console", False)),
        "console_mode": str(raw.get("console_mode") or "").strip().lower(),
        "console_allowlist": [str(x).strip().lower() for x in (raw.get("console_allowlist") or []) if str(x).strip()] if isinstance(raw.get("console_allowlist"), list) else [],
        "signed_policy": raw.get("signed_policy") if isinstance(raw.get("signed_policy"), dict) else {},
        "portable_cli": bool(raw.get("portable_cli", False)),
        "peers": raw.get("peers") if isinstance(raw.get("peers"), dict) else {},
        "public_key": str(raw.get("public_key") or "").strip(),
        "cluster_owner": str(raw.get("cluster_owner") or "").strip(),
        "admins": normalize_admins_list(raw.get("admins")),
        "member_permissions": normalize_member_permissions(raw.get("member_permissions")),
        "revoked_peers": [str(x) for x in (raw.get("revoked_peers") or []) if str(x).strip()] if isinstance(raw.get("revoked_peers"), list) else [],
        "pending_revocations": [str(x) for x in (raw.get("pending_revocations") or []) if str(x).strip()] if isinstance(raw.get("pending_revocations"), list) else [],
        "providers": raw.get("providers") if isinstance(raw.get("providers"), dict) else {},
    }
    if not cfg["public_key"]:
        kp = load_node_keypair_if_exists()
        if kp is not None:
            cfg["public_key"] = kp[2]
    return cfg


DEFAULT_MEMBER_PERMS: dict[str, bool] = {
    "can_host": True,
    "can_backup": True,
    "can_invite": False,
    "can_recover": False,
    "can_cleanup": False,
}

MEMBER_PERM_LABELS: dict[str, str] = {
    "can_host": "Start / Stop / Pause Hosting",
    "can_backup": "Create & Restore Backups",
    "can_invite": "Generate Invite Tokens",
    "can_recover": "Break-Glass Recover",
    "can_cleanup": "Cloud Storage Cleanup",
}


def normalize_admins_list(raw_admins: Any) -> list[str]:
    """Return deduplicated non-empty admin node_id list preserving order."""
    if not isinstance(raw_admins, list):
        return []
    out: list[str] = []
    for item in raw_admins:
        nid = str(item or "").strip()
        if nid and nid not in out:
            out.append(nid)
    return out


def normalize_member_permissions(raw_perms: Any) -> dict[str, dict[str, bool]]:
    """Normalize per-member permission overrides against DEFAULT_MEMBER_PERMS."""
    if not isinstance(raw_perms, dict):
        return {}
    out: dict[str, dict[str, bool]] = {}
    for raw_nid, val in raw_perms.items():
        nid = str(raw_nid or "").strip()
        if not nid or not isinstance(val, dict):
            continue
        cleaned: dict[str, bool] = {}
        for k in DEFAULT_MEMBER_PERMS:
            if k in val:
                cleaned[k] = bool(val[k])
        if cleaned:
            out[nid] = cleaned
    return out


def effective_cluster_owner(cfg: dict[str, Any]) -> str:
    """Return the single main cluster_owner node_id (falls back to first admin if unset)."""
    owner = str(cfg.get("cluster_owner") or "").strip()
    if owner:
        return owner
    admins = normalize_admins_list(cfg.get("admins"))
    return admins[0] if admins else ""


def is_cluster_owner(cfg: dict[str, Any], node_id: str | None = None) -> bool:
    """True when node_id is the single main cluster_owner (legacy open clusters stay open)."""
    if not cfg.get("enabled"):
        return True
    owner = effective_cluster_owner(cfg)
    if not owner:
        return True
    nid = str(cfg.get("node_id") if node_id is None else node_id).strip()
    return bool(nid and nid == owner)


def is_cluster_admin(cfg: dict[str, Any], node_id: str | None = None) -> bool:
    """True when node_id is cluster_owner or an admin (legacy clusters without owner/admins stay open)."""
    if not cfg.get("enabled"):
        return True
    owner = effective_cluster_owner(cfg)
    admins = normalize_admins_list(cfg.get("admins"))
    if not owner and not admins:
        return True
    nid = str(cfg.get("node_id") if node_id is None else node_id).strip()
    return bool(nid and (nid == owner or nid in admins))


def get_member_permissions(cfg: dict[str, Any], node_id: str | None = None) -> dict[str, bool]:
    """Return effective boolean permission map for owner, admin, or member."""
    if node_id is not None and not str(node_id).strip():
        return {k: False for k in DEFAULT_MEMBER_PERMS}
    if is_cluster_owner(cfg, node_id):
        return {k: True for k in DEFAULT_MEMBER_PERMS}
    nid = str(cfg.get("node_id") if node_id is None else node_id).strip()
    if not nid:
        return {k: False for k in DEFAULT_MEMBER_PERMS}
    is_adm = is_cluster_admin(cfg, nid)
    base = {k: True for k in DEFAULT_MEMBER_PERMS} if is_adm else dict(DEFAULT_MEMBER_PERMS)
    all_perms = normalize_member_permissions(cfg.get("member_permissions"))
    custom = all_perms.get(nid, {})
    return {k: bool(custom.get(k, base[k])) for k in DEFAULT_MEMBER_PERMS}


def has_cluster_perm(cfg: dict[str, Any], perm_key: str, node_id: str | None = None) -> bool:
    """Check whether node_id holds a specific cluster permission (owner cannot be restricted)."""
    if node_id is not None and not str(node_id).strip():
        return False
    if is_cluster_owner(cfg, node_id):
        return True
    return bool(get_member_permissions(cfg, node_id).get(perm_key, False))


def save_cluster_config(cfg: dict[str, Any]) -> dict[str, Any]:
    _atomic_write_json(cluster_config_path(), cfg)
    return load_cluster_config()


def _apply_peer_merge(
    target_cfg: dict[str, Any],
    remote_peers: dict[str, Any],
    extra_revoked: set[str] | None = None,
) -> bool:
    """Merge non-revoked entries from remote_peers into target_cfg['peers'] in place."""
    my_id = str(target_cfg.get("node_id") or "").strip()
    revoked = {
        str(x).strip()
        for x in (target_cfg.get("revoked_peers") or [])
        if str(x).strip()
    }
    if extra_revoked:
        revoked |= extra_revoked

    peers = target_cfg.setdefault("peers", {})
    if not isinstance(peers, dict):
        peers = {}
        target_cfg["peers"] = peers
    changed = False

    for pid, meta in remote_peers.items():
        pid_clean = str(pid or "").strip()
        if not pid_clean or pid_clean == my_id or pid_clean in revoked or not isinstance(meta, dict):
            continue
        port = _safe_int(meta.get("port"), _safe_int(target_cfg.get("agent_port"), DEFAULT_AGENT_PORT))
        name = str(meta.get("name") or pid_clean).strip() or pid_clean
        raw_eps = meta.get("endpoints") if isinstance(meta.get("endpoints"), list) else []
        eps: list[str] = []
        for ep in raw_eps:
            ep_s = str(ep or "").strip()
            if ep_s:
                if ":" not in ep_s:
                    ep_s = f"{ep_s}:{port}"
                if ep_s not in eps:
                    eps.append(ep_s)

        existing = peers.get(pid_clean)
        in_pk = str(meta.get("public_key") or "").strip()
        if not isinstance(existing, dict):
            entry = {
                "name": name,
                "endpoints": eps,
                "port": port,
                "os": str(meta.get("os") or ""),
            }
            if in_pk:
                entry["public_key"] = in_pk
            peers[pid_clean] = entry
            changed = True
            continue

        merged_eps = list(eps)
        for old_ep in existing.get("endpoints") or []:
            old_s = str(old_ep or "").strip()
            if old_s and old_s not in merged_eps:
                merged_eps.append(old_s)
        merged_eps = merged_eps[:16]
        pin_pk = not str(existing.get("public_key") or "").strip() and bool(in_pk)
        if (
            existing.get("name") != name
            or list(existing.get("endpoints") or []) != merged_eps
            or _safe_int(existing.get("port"), port) != port
            or pin_pk
        ):
            existing["name"] = name
            existing["endpoints"] = merged_eps
            existing["port"] = port
            if pin_pk:
                existing["public_key"] = in_pk
            if meta.get("os"):
                existing["os"] = str(meta["os"])
            changed = True
    return changed


def merge_remote_peers(
    cfg: dict[str, Any],
    remote_peers: dict[str, Any] | None,
    *,
    persist: bool = True,
    _locked: bool = False,
) -> bool:
    """Merge discovered peer endpoints from Cloudflare DO or multi-host tokens into cfg['peers']."""
    if not isinstance(remote_peers, dict) or not remote_peers:
        return False
    cfg_revoked = {str(x).strip() for x in (cfg.get("revoked_peers") or []) if str(x).strip()}
    if persist and cluster_config_path().is_file():
        with _CONFIG_MERGE_LOCK:
            cm = nullcontext() if _locked else cluster_mutex(timeout_seconds=10.0)
            with cm:
                disk_cfg = load_cluster_config()
                disk_revoked = {str(x).strip() for x in (disk_cfg.get("revoked_peers") or []) if str(x).strip()}
                changed_disk = _apply_peer_merge(disk_cfg, remote_peers, extra_revoked=cfg_revoked)
                _apply_peer_merge(cfg, remote_peers, extra_revoked=disk_revoked)
                if changed_disk:
                    save_cluster_config(disk_cfg)
                return changed_disk
    return _apply_peer_merge(cfg, remote_peers)


def load_ownership(cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    if cfg is None:
        cfg = load_cluster_config()
    raw = _read_json_strict(cluster_ownership_path())
    if not raw:
        return {
            "cluster_id": cfg["cluster_id"],
            "epoch": 1,
            "owner_id": cfg["node_id"],
            "owner_name": cfg["node_name"],
            "mc_state": "stopped",
            "mc_pid": None,
            "transfer_state": "idle",
            "transfer_id": "",
            "pending_new_owner": "",
            "last_manifest_sha256": "",
            "last_backup_file": "",
            "active_providers": [],
            "joining_addresses": {},
            "updated_at_utc": utc_now_iso(),
            "history": [],
        }
    raw.setdefault("cluster_id", cfg["cluster_id"])
    raw.setdefault("epoch", 1)
    raw.setdefault("owner_id", cfg["node_id"])
    raw.setdefault("owner_name", cfg["node_name"])
    raw.setdefault("mc_state", "stopped")
    raw.setdefault("mc_pid", None)
    raw.setdefault("transfer_state", "idle")
    raw.setdefault("transfer_id", "")
    raw.setdefault("pending_new_owner", "")
    raw.setdefault("last_manifest_sha256", "")
    raw.setdefault("last_backup_file", "")
    raw.setdefault("active_providers", [])
    raw.setdefault("joining_addresses", {})
    raw.setdefault("updated_at_utc", utc_now_iso())
    raw.setdefault("history", [])
    return raw


MAX_OWNERSHIP_HISTORY = 100


def save_ownership(ownership: dict[str, Any]) -> dict[str, Any]:
    out = dict(ownership)
    out["updated_at_utc"] = utc_now_iso()
    raw_hist = out.get("history")
    hist = list(raw_hist) if isinstance(raw_hist, list) else []
    if len(hist) > MAX_OWNERSHIP_HISTORY:
        hist = hist[-MAX_OWNERSHIP_HISTORY:]
    out["history"] = hist
    _atomic_write_json(cluster_ownership_path(), out)
    return out


def append_history(ownership: dict[str, Any], event: str, detail: str = "") -> None:
    raw_hist = ownership.get("history")
    hist = list(raw_hist) if isinstance(raw_hist, list) else []
    try:
        ep = int(ownership.get("epoch") or 0)
    except (TypeError, ValueError):
        ep = 0
    hist.append({
        "at": utc_now_iso(),
        "event": event,
        "epoch": ep,
        "owner_id": str(ownership.get("owner_id") or ""),
        "detail": detail,
    })
    ownership["history"] = hist[-MAX_OWNERSHIP_HISTORY:]


def generate_cluster_secret() -> str:
    return secrets.token_hex(32)


def node_keypair_path(state_dir: Path | None = None) -> Path:
    base = Path(state_dir) if state_dir is not None else get_cluster_state_dir()
    return base / NODE_KEYPAIR_FILENAME


def load_node_keypair_if_exists(state_dir: Path | None = None) -> tuple[bytes, bytes, str] | None:
    """Return (seed_bytes, pub_bytes, pub_b64u) if local node Ed25519 keypair exists and is valid."""
    from utils import ed25519

    kp_path = node_keypair_path(state_dir)
    if not kp_path.is_file():
        return None
    try:
        raw = json.loads(kp_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return None
        seed = ed25519.b64u_decode(str(raw.get("seed") or ""))
        if len(seed) != 32:
            return None
        pub = ed25519.public_key_from_seed(seed)
        return seed, pub, ed25519.b64u_encode(pub)
    except Exception:
        return None


def ensure_node_keypair(state_dir: Path | None = None) -> tuple[bytes, bytes, str]:
    """Load or generate per-node Ed25519 keypair stored locally with 0600 permissions."""
    from utils import ed25519

    with _KEYPAIR_LOCK:
        existing = load_node_keypair_if_exists(state_dir)
        if existing is not None:
            kp_path = node_keypair_path(state_dir)
            if os.name != "nt":
                try:
                    if (kp_path.stat().st_mode & 0o777) != 0o600:
                        os.chmod(kp_path, 0o600)
                except OSError:
                    pass
            return existing
        kp_path = node_keypair_path(state_dir)
        kp_path.parent.mkdir(parents=True, exist_ok=True)
        seed, pub = ed25519.generate_keypair()
        pub_b64 = ed25519.b64u_encode(pub)
        _atomic_write_json(kp_path, {"seed": ed25519.b64u_encode(seed), "public_key": pub_b64})
        if os.name != "nt":
            try:
                os.chmod(kp_path, 0o600)
            except OSError:
                pass
        return seed, pub, pub_b64


def _local_config_node_id_no_create() -> str:
    cfg_p = cluster_config_path()
    if not cfg_p.is_file():
        return ""
    try:
        raw = json.loads(cfg_p.read_text(encoding="utf-8"))
        return str((raw or {}).get("node_id") or "").strip() if isinstance(raw, dict) else ""
    except Exception:
        return ""


def sign_cluster_headers(
    cluster_secret: str,
    method: str,
    path: str,
    body_bytes: bytes = b"",
    *,
    sender_id: str = "",
    ed25519_seed: bytes | None = None,
) -> dict[str, str]:
    from utils import ed25519

    ts = str(int(time.time()))
    nonce = secrets.token_hex(8)
    body_hash = hashlib.sha256(body_bytes).hexdigest()
    canonical = f"{method.upper()}\n{path}\n{ts}\n{nonce}\n{body_hash}"
    if sender_id:
        canonical += f"\n{sender_id}"
    canonical_bytes = canonical.encode("utf-8")
    sig = hmac.new(cluster_secret.encode("utf-8"), canonical_bytes, hashlib.sha256).hexdigest()
    hdrs: dict[str, str] = {
        "X-MC-Cluster-TS": ts,
        "X-MC-Cluster-Nonce": nonce,
        "X-MC-Cluster-Sig": sig,
        "X-MC-Cluster-Sender": sender_id,
    }
    kp_seed = ed25519_seed
    kp_pub_b64 = ""
    if kp_seed is not None:
        kp_pub_b64 = ed25519.b64u_encode(ed25519.public_key_from_seed(kp_seed))
    else:
        local_nid = _local_config_node_id_no_create()
        if not sender_id or (local_nid and sender_id == local_nid):
            loaded = load_node_keypair_if_exists()
            if loaded is not None:
                kp_seed, _pub, kp_pub_b64 = loaded
    if kp_seed is not None and kp_pub_b64:
        node_sig = ed25519.sign(kp_seed, canonical_bytes)
        hdrs[NODE_PUBKEY_HEADER] = kp_pub_b64
        hdrs[NODE_SIG_HEADER] = ed25519.b64u_encode(node_sig)
    return hdrs


def verify_cluster_ed25519(
    method: str,
    path: str,
    headers: Any,
    body_bytes: bytes,
    expected_pubkey_b64u: str,
) -> tuple[bool, str]:
    """Verify per-member Ed25519 signature bound to the request canonical string."""
    from utils import ed25519

    exp_pk_str = str(expected_pubkey_b64u or "").strip()
    if not exp_pk_str:
        return False, "No registered Ed25519 public key for sender"
    hdr_pk = str(headers.get(NODE_PUBKEY_HEADER, "") or "").strip()
    if hdr_pk and hdr_pk != exp_pk_str:
        return False, "Sender Ed25519 public key mismatch"
    sig_str = str(headers.get(NODE_SIG_HEADER, "") or "").strip()
    if not sig_str:
        return False, "Missing Ed25519 signature header"
    ts_raw = str(headers.get("X-MC-Cluster-TS", "") or "").strip()
    nonce = str(headers.get("X-MC-Cluster-Nonce", "") or "").strip()
    sender = str(headers.get("X-MC-Cluster-Sender", "") or "").strip()
    body_hash = hashlib.sha256(body_bytes).hexdigest()
    canonical = f"{method.upper()}\n{path}\n{ts_raw}\n{nonce}\n{body_hash}"
    if sender:
        canonical += f"\n{sender}"
    try:
        pub_bytes = ed25519.b64u_decode(exp_pk_str)
        sig_bytes = ed25519.b64u_decode(sig_str)
    except Exception:
        return False, "Malformed Ed25519 key or signature encoding"
    if not ed25519.verify(pub_bytes, canonical.encode("utf-8"), sig_bytes):
        return False, "Invalid Ed25519 member signature"
    return True, "OK"


def sign_worker_headers(
    node_id: str,
    action: str,
    body_bytes: bytes = b"",
    *,
    ed25519_seed: bytes | None = None,
    cluster_id: str = "",
    sig_version: int = 1,
) -> dict[str, str]:
    """Create Ed25519 auth headers for Cloudflare Worker actions (v1 legacy or v2 cluster-bound)."""
    from utils import ed25519

    nid = str(node_id or "").strip()
    if not nid:
        return {}
    kp_seed = ed25519_seed
    kp_pub_b64 = ""
    if kp_seed is not None:
        kp_pub_b64 = ed25519.b64u_encode(ed25519.public_key_from_seed(kp_seed))
    else:
        local_nid = _local_config_node_id_no_create()
        if not local_nid or nid == local_nid:
            kp_seed, _pub, kp_pub_b64 = ensure_node_keypair()
    if kp_seed is None or not kp_pub_b64:
        return {}
    ts = str(int(time.time()))
    nonce = secrets.token_hex(8)
    body_hash = hashlib.sha256(body_bytes).hexdigest()
    ver = int(sig_version or 1)
    cid = str(cluster_id or "").strip()
    if ver == 2 and cid:
        canonical = f"{ts}\n{nonce}\n{cid}\n{nid}\nPOST\n{action}\n{body_hash}".encode("utf-8")
    elif ver == 1:
        canonical = f"{ts}\n{nonce}\n{nid}\nPOST\n{action}\n{body_hash}".encode("utf-8")
    else:
        raise ValueError(f"Unsupported Ed25519 signing version '{sig_version}' (cluster_id required for v2)")
    sig_b64 = ed25519.b64u_encode(ed25519.sign(kp_seed, canonical))
    hdrs = {
        NODE_ID_HEADER: nid,
        NODE_TS_HEADER: ts,
        NODE_NONCE_HEADER: nonce,
        NODE_PUBKEY_HEADER: kp_pub_b64,
        NODE_SIG_HEADER: sig_b64,
    }
    if ver == 2 and cid:
        hdrs["X-MC-Ed-Sig-Ver"] = "2"
    return hdrs


def _policy_canonical_bytes(policy_body: dict[str, Any]) -> bytes:
    canonical = {
        "cluster_id": str(policy_body.get("cluster_id") or "").strip(),
        "owner_id": str(policy_body.get("owner_id") or "").strip(),
        "owner_public_key": str(policy_body.get("owner_public_key") or "").strip(),
        "policy_revision": int(policy_body.get("policy_revision") or 0),
        "issued_at": int(policy_body.get("issued_at") or 0),
        "expires_at": int(policy_body.get("expires_at") or 0),
        "admins": normalize_admins_list(policy_body.get("admins")),
        "member_permissions": normalize_member_permissions(policy_body.get("member_permissions")),
        "console_mode": str(policy_body.get("console_mode") or "").strip().lower(),
        "console_allowlist": sorted({str(x).strip().lower() for x in (policy_body.get("console_allowlist") or []) if str(x).strip()}),
    }
    return json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_permission_policy(
    cfg: dict[str, Any],
    *,
    revision: int | None = None,
    ttl_seconds: int = 604800,
    ed25519_seed: bytes | None = None,
) -> dict[str, Any]:
    """Create an Ed25519-signed permission policy bound to cluster_id and owner identity."""
    from utils import ed25519

    owner_id = effective_cluster_owner(cfg) or str(cfg.get("node_id") or "").strip()
    if ed25519_seed is not None:
        seed = ed25519_seed
        pub_b64 = ed25519.b64u_encode(ed25519.public_key_from_seed(seed))
    else:
        seed, _pub, pub_b64 = ensure_node_keypair()
    prev_rev = int(((cfg.get("signed_policy") or {}) if isinstance(cfg.get("signed_policy"), dict) else {}).get("policy_revision") or 0)
    rev = int(revision) if revision is not None else (prev_rev + 1)
    now_ts = int(time.time())
    body = {
        "cluster_id": str(cfg.get("cluster_id") or "").strip(),
        "owner_id": owner_id,
        "owner_public_key": pub_b64,
        "policy_revision": rev,
        "issued_at": now_ts,
        "expires_at": now_ts + max(60, int(ttl_seconds)),
        "admins": normalize_admins_list(cfg.get("admins")) or ([owner_id] if owner_id else []),
        "member_permissions": normalize_member_permissions(cfg.get("member_permissions")),
        "console_mode": str(cfg.get("console_mode") or "").strip().lower(),
        "console_allowlist": sorted({str(x).strip().lower() for x in (cfg.get("console_allowlist") or []) if str(x).strip()}),
    }
    sig_b64 = ed25519.b64u_encode(ed25519.sign(seed, _policy_canonical_bytes(body)))
    body["signature"] = sig_b64
    return body


def verify_permission_policy(
    policy: Any,
    *,
    expected_cluster_id: str,
    expected_owner_id: str,
    expected_owner_pubkey: str,
    min_revision: int = 0,
    now: int | None = None,
) -> tuple[bool, str]:
    """Verify Ed25519 signature, cluster/owner binding, monotonic revision, and lease expiry."""
    from utils import ed25519

    if not isinstance(policy, dict) or not policy:
        return False, "Missing or malformed permission policy"
    sig_str = str(policy.get("signature") or "").strip()
    if not sig_str:
        return False, "Unsigned permission policy rejected"
    if str(policy.get("cluster_id") or "").strip() != str(expected_cluster_id or "").strip():
        return False, "Permission policy belongs to a different cluster"
    if str(policy.get("owner_id") or "").strip() != str(expected_owner_id or "").strip():
        return False, "Permission policy owner_id mismatch"
    pol_pk = str(policy.get("owner_public_key") or "").strip()
    exp_pk = str(expected_owner_pubkey or "").strip()
    if not exp_pk or pol_pk != exp_pk:
        return False, "Permission policy owner_public_key mismatch"
    raw_rev = policy.get("policy_revision")
    raw_iss = policy.get("issued_at")
    raw_exp = policy.get("expires_at")
    if (
        not isinstance(raw_rev, int) or isinstance(raw_rev, bool)
        or not isinstance(raw_iss, int) or isinstance(raw_iss, bool)
        or not isinstance(raw_exp, int) or isinstance(raw_exp, bool)
    ):
        return False, "Malformed policy revision or timestamps"
    rev, issued, expires = raw_rev, raw_iss, raw_exp
    if rev < 1 or rev < int(min_revision):
        return False, f"Stale or rolled-back policy revision ({rev} < {min_revision})"
    now_ts = int(now if now is not None else time.time())
    if issued > now_ts + 60:
        return False, "Permission policy issued_at is in the future"
    if expires <= now_ts:
        return False, "Permission policy lease has expired"
    try:
        pub_bytes = ed25519.b64u_decode(exp_pk)
        sig_bytes = ed25519.b64u_decode(sig_str)
    except Exception:
        return False, "Malformed Ed25519 policy key or signature"
    if not ed25519.verify(pub_bytes, _policy_canonical_bytes(policy), sig_bytes):
        return False, "Invalid Ed25519 permission policy signature"
    return True, "OK"


def apply_signed_policy(cfg: dict[str, Any], policy: dict[str, Any], *, now: int | None = None) -> tuple[bool, str, dict[str, Any]]:
    """Verify and atomically apply an owner-signed permission policy into cfg."""
    owner_id = effective_cluster_owner(cfg) or str(policy.get("owner_id") or "").strip()
    if not owner_id:
        return False, "Cluster owner identity unknown", cfg
    if owner_id == str(cfg.get("node_id") or "").strip():
        owner_pk = str(cfg.get("public_key") or "").strip()
    else:
        owner_pk = str(((cfg.get("peers") or {}).get(owner_id) or {}).get("public_key") or "").strip()
    min_rev = int(((cfg.get("signed_policy") or {}) if isinstance(cfg.get("signed_policy"), dict) else {}).get("policy_revision") or 0)
    ok, msg = verify_permission_policy(
        policy,
        expected_cluster_id=str(cfg.get("cluster_id") or "").strip(),
        expected_owner_id=owner_id,
        expected_owner_pubkey=owner_pk,
        min_revision=min_rev,
        now=now,
    )
    if not ok:
        return False, msg, cfg
    updated = dict(cfg)
    updated["admins"] = normalize_admins_list(policy.get("admins"))
    updated["member_permissions"] = normalize_member_permissions(policy.get("member_permissions"))
    updated["console_mode"] = str(policy.get("console_mode") or "").strip().lower()
    updated["console_allowlist"] = sorted({str(x).strip().lower() for x in (policy.get("console_allowlist") or []) if str(x).strip()})
    updated["signed_policy"] = dict(policy)
    return True, "OK", updated


def verify_cluster_headers(
    cluster_secret: str,
    method: str,
    path: str,
    headers: Any,
    body_bytes: bytes = b"",
) -> tuple[bool, str]:
    if not cluster_secret:
        return False, "Cluster secret not configured on this host"
    ts_raw = str(headers.get("X-MC-Cluster-TS", "") or "").strip()
    nonce = str(headers.get("X-MC-Cluster-Nonce", "") or "").strip()
    sig = str(headers.get("X-MC-Cluster-Sig", "") or "").strip()
    if not ts_raw or not nonce or not sig:
        return False, "Missing cluster authentication headers"
    try:
        ts = int(ts_raw)
    except ValueError:
        return False, "Invalid timestamp header"
    now = int(time.time())
    if abs(now - ts) > HMAC_WINDOW_SECONDS:
        return False, "Cluster request timestamp outside allowed clock skew window"

    body_hash = hashlib.sha256(body_bytes).hexdigest()
    canonical = f"{method.upper()}\n{path}\n{ts_raw}\n{nonce}\n{body_hash}"
    sender = str(headers.get("X-MC-Cluster-Sender", "") or "").strip()
    if sender:
        canonical += f"\n{sender}"
    canonical_bytes = canonical.encode("utf-8")
    expected = hmac.new(cluster_secret.encode("utf-8"), canonical_bytes, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig.lower(), expected.lower()):
        return False, "Invalid cluster HMAC signature"

    # Reject replayed nonces within the active clock skew window
    secret_scope = hashlib.sha256(cluster_secret.encode("utf-8")).hexdigest()[:16]
    nonce_key = (secret_scope, nonce)
    now_f = float(now)
    with _NONCE_LOCK:
        expired = [k for k, exp in _USED_NONCES.items() if exp <= now_f]
        for k in expired:
            _USED_NONCES.pop(k, None)
        if nonce_key in _USED_NONCES:
            return False, "Replay detected: duplicate cluster nonce"
        if len(_USED_NONCES) >= MAX_CACHED_NONCES:
            overflow = len(_USED_NONCES) - MAX_CACHED_NONCES + 1
            for k in list(_USED_NONCES.keys())[:overflow]:
                _USED_NONCES.pop(k, None)
        _USED_NONCES[nonce_key] = now_f + HMAC_WINDOW_SECONDS + 5
    return True, "OK"


def local_api_token_path(state_dir: Path | None = None) -> Path:
    base = Path(state_dir) if state_dir is not None else get_cluster_state_dir()
    return base / LOCAL_TOKEN_FILENAME


def get_or_create_local_token(state_dir: Path | None = None) -> str:
    """Return a user-readable-only random secret token authenticating loopback `/v1/local/*` calls."""
    with _LOCAL_TOKEN_LOCK:
        tok_path = local_api_token_path(state_dir)
        tok_path.parent.mkdir(parents=True, exist_ok=True)
        if tok_path.is_file():
            try:
                existing = tok_path.read_text(encoding="utf-8", errors="replace").strip()
                if len(existing) >= 32:
                    if os.name != "nt":
                        try:
                            if (tok_path.stat().st_mode & 0o777) != 0o600:
                                os.chmod(tok_path, 0o600)
                        except OSError:
                            pass
                    return existing
            except OSError:
                pass

        token = secrets.token_hex(32)
        if os.name != "nt":
            fd: int | None = None
            try:
                fd = os.open(str(tok_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fd = None
                    fh.write(token + "\n")
                return token
            except FileExistsError:
                if fd is not None:
                    os.close(fd)
                try:
                    existing = tok_path.read_text(encoding="utf-8", errors="replace").strip()
                    if len(existing) >= 32:
                        return existing
                except OSError:
                    pass
        else:
            try:
                with open(tok_path, "x", encoding="utf-8") as fh:
                    fh.write(token + "\n")
                return token
            except FileExistsError:
                try:
                    existing = tok_path.read_text(encoding="utf-8", errors="replace").strip()
                    if len(existing) >= 32:
                        return existing
                except OSError:
                    pass

        tmp = tok_path.with_name(f".{tok_path.name}.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:8]}.tmp")
        try:
            if os.name != "nt":
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(token + "\n")
                    fh.flush()
                    os.fsync(fh.fileno())
            else:
                tmp.write_text(token + "\n", encoding="utf-8")
            os.replace(tmp, tok_path)
        finally:
            tmp.unlink(missing_ok=True)
        return token


def fetch_coordinator_state(cfg: dict[str, Any]) -> tuple[bool, str, dict[str, Any] | None, str | None]:
    """Read optional external CAS coordinator state (ETag-protected)."""
    coord = str(cfg.get("coordinator_url") or "").strip().rstrip("/")
    if not coord:
        return True, "No external coordinator configured", None, None
    if requests is None:
        return False, "requests library missing for coordinator check", None, None
    cid = str(cfg.get("cluster_id") or DEFAULT_CLUSTER_ID)
    url = f"{coord}/cluster/{cid}.json"
    try:
        r = requests.get(url, headers={"X-Firebase-ETag": "true"}, timeout=4.0)
        if r.status_code != 200:
            return False, f"External coordinator HTTP {r.status_code}", None, None
        etag = r.headers.get("ETag")
        data = r.json()
        return True, "OK", (data if isinstance(data, dict) else None), etag
    except Exception as e:
        return False, f"External coordinator unreachable: {e}", None, None


def cas_update_coordinator_state(
    cfg: dict[str, Any],
    new_state: dict[str, Any],
    expected_etag: str | None,
) -> tuple[bool, str]:
    coord = str(cfg.get("coordinator_url") or "").strip().rstrip("/")
    if not coord:
        return True, "No external coordinator"
    if requests is None:
        return False, "requests library missing"
    cid = str(cfg.get("cluster_id") or DEFAULT_CLUSTER_ID)
    url = f"{coord}/cluster/{cid}.json"
    headers: dict[str, str] = {}
    if expected_etag:
        headers["If-Match"] = expected_etag
    try:
        r = requests.put(url, json=new_state, headers=headers, timeout=5.0)
        if r.status_code in (200, 204):
            return True, "Coordinator updated"
        if r.status_code == 412:
            return False, "External coordinator CAS conflict (412)"
        return False, f"External coordinator update failed (HTTP {r.status_code})"
    except Exception as e:
        return False, f"External coordinator update error: {e}"


def peer_endpoints(cfg: dict[str, Any], peer_id: str) -> list[str]:
    peers = cfg.get("peers") or {}
    row = peers.get(peer_id) or {}
    endpoints: list[str] = []
    for ep in row.get("endpoints") or []:
        ep_s = str(ep).strip()
        if ep_s and ep_s not in endpoints:
            endpoints.append(ep_s)
    ts_ip = str(row.get("tailscale_ip") or "").strip()
    port = int(row.get("port") or cfg.get("agent_port") or DEFAULT_AGENT_PORT)
    if ts_ip:
        host_part = f"[{ts_ip}]" if (":" in ts_ip and not ts_ip.startswith("[")) else ts_ip
        cand = f"{host_part}:{port}"
        if cand not in endpoints:
            endpoints.append(cand)
    lan_ip = str(row.get("lan_ip") or "").strip()
    if lan_ip:
        cand = f"{lan_ip}:{port}"
        if cand not in endpoints:
            endpoints.append(cand)
    return endpoints


def _short_net_err(exc: Exception) -> str:
    """Summarize socket/requests errors concisely without raw urllib3 object dumps."""
    raw = str(exc or "")
    low = raw.lower()
    if "timed out" in low or "timeout" in low:
        return "timed out"
    if "connection refused" in low or "actively refused" in low or "10061" in low or "errno 111" in low:
        return "connection refused"
    if "name or service not known" in low or "getaddrinfo failed" in low or "nodename nor servname" in low:
        return "host unresolved"
    if "no route to host" in low or "network is unreachable" in low:
        return "unreachable"
    first = raw.splitlines()[0].strip() if raw else exc.__class__.__name__
    return (first[:60] + "...") if len(first) > 63 else first


def query_peer_status(
    cfg: dict[str, Any],
    peer_id: str,
    timeout: float | tuple[float, float] = (1.5, 4.0),
) -> tuple[bool, str, dict[str, Any]]:
    if requests is None:
        return False, "Python 'requests' package is required", {}
    eps = peer_endpoints(cfg, peer_id)
    if not eps:
        return False, f"No network endpoints configured for peer '{peer_id}'", {}
    secret = str(cfg.get("cluster_secret") or "")
    path = "/v1/cluster/status"
    if isinstance(timeout, (int, float)):
        req_timeout: float | tuple[float, float] = (min(1.5, float(timeout)), float(timeout))
    else:
        req_timeout = timeout
    errs: list[str] = []
    for ep in eps:
        url = f"http://{ep}{path}"
        try:
            headers = sign_cluster_headers(secret, "GET", path, b"", sender_id=cfg["node_id"])
            r = requests.get(url, headers=headers, timeout=req_timeout)
            if r.status_code == 200:
                data = r.json()
                if isinstance(data, dict) and data.get("ok"):
                    data["_endpoint"] = ep
                    return True, "OK", data
            errs.append(f"{ep}: HTTP {r.status_code}")
        except Exception as e:
            errs.append(f"{ep}: {_short_net_err(e)}")
    return False, f"Peer '{peer_id}' unreachable ({'; '.join(errs) or 'no response'})", {}


def query_peers_parallel(
    cfg: dict[str, Any],
    peer_ids: list[str] | None = None,
    timeout: float | tuple[float, float] = (1.5, 4.0),
) -> list[tuple[str, bool, str, dict[str, Any]]]:
    """Query multiple peers concurrently, preserving input order."""
    ids = list(peer_ids if peer_ids is not None else (cfg.get("peers") or {}).keys())
    if not ids:
        return []
    if len(ids) == 1:
        pid = ids[0]
        ok_p, msg_p, pdata = query_peer_status(cfg, pid, timeout=timeout)
        return [(pid, ok_p, msg_p, pdata)]
    import concurrent.futures
    results: dict[str, tuple[bool, str, dict[str, Any]]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(ids))) as pool:
        futs = {pool.submit(query_peer_status, cfg, pid, timeout=timeout): pid for pid in ids}
        for fut in concurrent.futures.as_completed(futs):
            pid = futs[fut]
            try:
                results[pid] = fut.result()
            except Exception as e:
                results[pid] = (False, f"Peer '{pid}' query error: {e}", {})
    return [(pid, *results[pid]) for pid in ids]


def get_startup_timeout_seconds(cfg: dict[str, Any] | None = None, *, default: float = 180.0) -> float:
    """Resolve configurable Minecraft startup wait timeout (seconds), floored at 30s."""
    raw = os.environ.get("MC_STARTUP_TIMEOUT_SECONDS")
    if raw is None or not str(raw).strip():
        raw = (cfg or {}).get("startup_timeout_seconds", default)
    try:
        val = float(raw)
    except (TypeError, ValueError):
        val = float(default)
    if val != val:  # NaN guard
        val = float(default)
    return max(30.0, val)


def evaluate_local_start_safety(
    cfg: dict[str, Any],
    ownership: dict[str, Any],
    local_runtime: dict[str, Any],
) -> dict[str, Any]:
    """Fail-closed evaluation of whether this host may start Minecraft locally."""
    if not cfg.get("enabled"):
        return {
            "can_start": True,
            "needs_handover": False,
            "owner_id": cfg["node_id"],
            "reason": "Standalone mode (two-host cluster not paired yet).",
        }

    if not cfg.get("cluster_secret"):
        return {
            "can_start": False,
            "needs_handover": False,
            "owner_id": ownership.get("owner_id", ""),
            "reason": "Cluster secret missing. Re-run pairing setup before starting.",
        }

    transfer_state = str(ownership.get("transfer_state") or "idle")
    owner_id = str(ownership.get("owner_id") or "")
    my_id = str(cfg["node_id"])
    local_epoch = int(ownership.get("epoch") or 1)

    # Verify optional external coordinator if configured
    coord_ok, coord_msg, coord_data, _ = fetch_coordinator_state(cfg)
    if not coord_ok:
        return {
            "can_start": False,
            "needs_handover": False,
            "owner_id": owner_id,
            "reason": f"Fail-closed: {coord_msg}",
        }
    if coord_data is not None:
        c_epoch = int(coord_data.get("epoch") or 0)
        c_owner = str(coord_data.get("owner_id") or "")
        if c_epoch > local_epoch or (c_owner and c_owner != my_id):
            return {
                "can_start": False,
                "needs_handover": (c_owner != my_id),
                "owner_id": c_owner or owner_id,
                "reason": f"Coordinator reports active owner '{c_owner}' at epoch {c_epoch} (local: '{owner_id}' @ {local_epoch}).",
            }

    if transfer_state != "idle":
        pending_who = str(ownership.get("pending_new_owner") or "").strip()
        target_hint = f" to '{pending_who}'" if pending_who else ""
        if pending_who and owner_id == my_id:
            action_hint = (
                f"Have '{pending_who}' re-run 'mcserver on' to finish/resume, "
                "or run 'mcserver handover-abort' (or 'mcserver recover') if the handover was cancelled."
            )
        else:
            action_hint = "Run 'mcserver recover' (or 'mcserver handover-abort') after checking peer ownership."
        return {
            "can_start": False,
            "needs_handover": (owner_id != my_id),
            "owner_id": owner_id,
            "reason": f"Fail-closed: interrupted or active handover (transfer_state={transfer_state}{target_hint}). {action_hint}",
        }

    if owner_id != my_id:
        return {
            "can_start": False,
            "needs_handover": True,
            "owner_id": owner_id,
            "reason": f"Host ownership belongs to '{ownership.get('owner_name') or owner_id}' (epoch {local_epoch}).",
        }

    # We appear to be the owner at local_epoch. Verify with active peer(s) if reachable.
    revoked_set = {str(x).strip() for x in (cfg.get("revoked_peers") or []) if str(x).strip()}
    for peer_id in (cfg.get("peers") or {}).keys():
        if peer_id == my_id or peer_id in revoked_set:
            continue
        ok_p, _msg_p, pdata = query_peer_status(cfg, peer_id, timeout=5.0)
        if ok_p:
            p_own = pdata.get("ownership") or {}
            p_epoch = int(p_own.get("epoch") or 0)
            p_owner = str(p_own.get("owner_id") or "")
            p_run = pdata.get("runtime") or {}
            if p_run.get("running"):
                return {
                    "can_start": False,
                    "needs_handover": False,
                    "owner_id": p_owner or peer_id,
                    "reason": f"Fail-closed: peer '{peer_id}' is currently running Minecraft!",
                }
            if p_epoch > local_epoch:
                return {
                    "can_start": False,
                    "needs_handover": (p_owner != my_id),
                    "owner_id": p_owner,
                    "reason": f"Fail-closed: peer '{peer_id}' has newer epoch {p_epoch} (owner '{p_owner}') > local epoch {local_epoch}.",
                }
            if p_epoch == local_epoch and p_owner and p_owner != my_id:
                return {
                    "can_start": False,
                    "needs_handover": False,
                    "owner_id": p_owner,
                    "reason": f"Fail-closed: split-brain detected at epoch {local_epoch} (local owner '{my_id}', peer thinks '{p_owner}').",
                }

    # Check local crash recovery state
    if str(ownership.get("mc_state")) == "running" and not local_runtime.get("running"):
        return {
            "can_start": True,
            "needs_handover": False,
            "unclean_previous_exit": True,
            "owner_id": my_id,
            "reason": "Previous local Minecraft session ended unexpectedly; local ownership verified.",
        }

    return {
        "can_start": True,
        "needs_handover": False,
        "unclean_previous_exit": False,
        "owner_id": my_id,
        "reason": "Local exclusive ownership verified.",
    }


SERVER_MARKER_FILENAME = ".pmw-server.json"


def ensure_server_marker(cfg: dict[str, Any]) -> None:
    """Write a machine-local unique identity marker into an existing server_dir for safe move detection."""
    sdir_raw = str(cfg.get("server_dir") or "").strip()
    if not sdir_raw:
        return
    sdir = Path(sdir_raw).expanduser()
    if not sdir.is_dir():
        return
    uid = str(cfg.get("server_uid") or "").strip()
    if not uid:
        uid = secrets.token_hex(12)
        cfg["server_uid"] = uid
        try:
            if cluster_config_path().is_file():
                save_cluster_config(cfg)
        except Exception:
            pass
    marker = {
        "server_uid": uid,
        "cluster_id": str(cfg.get("cluster_id") or ""),
        "profile": str(cfg.get("profile_name") or ""),
    }
    marker_p = sdir / SERVER_MARKER_FILENAME
    try:
        cur_txt = marker_p.read_text(encoding="utf-8") if marker_p.is_file() else ""
        cur_obj = json.loads(cur_txt) if cur_txt else {}
        if isinstance(cur_obj, dict) and cur_obj.get("server_uid") == uid and cur_obj.get("cluster_id") == marker["cluster_id"]:
            return
    except Exception:
        pass
    try:
        _atomic_write_json(marker_p, marker)
    except OSError:
        pass


def find_moved_server_dir(
    cfg: dict[str, Any],
    *,
    search_roots: list[Path] | None = None,
) -> Path | None:
    """Safely detect a renamed/moved server_dir ONLY on exact 1-to-1 server_uid + cluster_id marker match."""
    cur_srv = Path(str(cfg.get("server_dir") or "")).expanduser()
    if cur_srv.is_dir():
        return None
    uid = str(cfg.get("server_uid") or "").strip()
    cid = str(cfg.get("cluster_id") or "").strip()
    if not uid or not cid:
        return None

    other_dirs: set[str] = set()
    cur_prof = str(cfg.get("profile_name") or "").strip()
    try:
        for prof in list_server_profiles():
            if cur_prof and prof.get("profile") == cur_prof:
                continue
            od = str((prof.get("config") or {}).get("server_dir") or "").strip()
            if od:
                other_dirs.add(os.path.normcase(os.path.realpath(Path(od).expanduser())))
    except Exception:
        pass

    if search_roots is None:
        home = Path.home()
        old_smp = Path(str(cfg.get("smp_root") or "")).expanduser()
        candidates = [
            cur_srv.parent,
            cur_srv.parent.parent,
            old_smp,
            old_smp.parent,
            home / "Games" / "minecraft",
            home / "Games",
            home / "Desktop",
            home / "Documents",
        ]
    else:
        candidates = list(search_roots)

    roots: list[Path] = []
    seen_roots: set[str] = set()
    for cand in candidates:
        try:
            rp = cand.expanduser().resolve()
        except OSError:
            continue
        key = os.path.normcase(str(rp))
        if rp.is_dir() and key not in seen_roots:
            seen_roots.add(key)
            roots.append(rp)

    matches: list[Path] = []
    seen_dirs: set[str] = set()
    visited = 0
    max_visits = 400

    def _scan(dir_p: Path, depth: int) -> None:
        nonlocal visited
        if visited >= max_visits or depth > 2:
            return
        try:
            key = os.path.normcase(os.path.realpath(dir_p))
        except OSError:
            return
        if key in seen_dirs:
            return
        seen_dirs.add(key)
        visited += 1

        mp = dir_p / SERVER_MARKER_FILENAME
        if mp.is_file() and key not in other_dirs:
            try:
                data = json.loads(mp.read_text(encoding="utf-8"))
                if (
                    isinstance(data, dict)
                    and str(data.get("server_uid") or "").strip() == uid
                    and str(data.get("cluster_id") or "").strip() == cid
                ):
                    matches.append(dir_p.resolve())
                    return
            except Exception:
                pass

        if depth < 2:
            try:
                with os.scandir(dir_p) as it:
                    for de in it:
                        if de.is_dir(follow_symlinks=False) and not de.name.startswith("."):
                            _scan(Path(de.path), depth + 1)
                            if visited >= max_visits:
                                return
            except OSError:
                pass

    for r in roots:
        _scan(r, 0)
        if len(matches) > 1 or visited >= max_visits:
            break

    return matches[0] if len(matches) == 1 else None


def find_conflicting_server_profile(
    server_dir: str | Path,
    smp_root: str | Path = "",
    *,
    exclude_profile: str = "",
) -> str | None:
    """Return another profile's slug if `server_dir` or `smp_root` overlaps its folders."""
    try:
        srv_key = os.path.normcase(os.path.realpath(Path(server_dir).expanduser()))
    except OSError:
        srv_key = ""
    try:
        smp_key = os.path.normcase(os.path.realpath(Path(smp_root).expanduser())) if smp_root else ""
    except OSError:
        smp_key = ""
    excl = str(exclude_profile or "").strip()
    try:
        for prof in list_server_profiles():
            pslug = str(prof.get("profile") or "").strip()
            if excl and pslug == excl:
                continue
            pcfg = prof.get("config") or {}
            if not pcfg.get("enabled") and not pcfg.get("server_dir"):
                continue
            od_srv = str(pcfg.get("server_dir") or "").strip()
            od_smp = str(pcfg.get("smp_root") or "").strip()
            if od_srv:
                try:
                    other_srv_key = os.path.normcase(os.path.realpath(Path(od_srv).expanduser()))
                    if srv_key and other_srv_key == srv_key:
                        return pslug
                    if smp_key and other_srv_key == smp_key:
                        return pslug
                except OSError:
                    pass
            if od_smp and smp_key:
                try:
                    other_smp_key = os.path.normcase(os.path.realpath(Path(od_smp).expanduser()))
                    if other_smp_key == smp_key or (srv_key and other_smp_key == srv_key):
                        return pslug
                except OSError:
                    pass
    except Exception:
        pass
    return None


def suggest_unique_smp_root(base_name: str, *, exclude_profile: str = "") -> Path:
    """Suggest an isolated `~/Games/minecraft/<slug>` path not claimed by another profile."""
    slug = _slugify_profile(base_name or DEFAULT_SMP_NAME)
    base_dir = Path.home() / "Games" / "minecraft"
    for idx in range(1, 100):
        cand_name = slug if idx == 1 else f"{slug}-{idx}"
        cand_root = base_dir / cand_name
        cand_srv = cand_root / DEFAULT_SERVER_SUBDIR
        if find_conflicting_server_profile(cand_srv, cand_root, exclude_profile=exclude_profile):
            continue
        if not cand_root.exists():
            return cand_root
        # Only reuse an existing folder if it is not marked as belonging to a different cluster
        marker = cand_srv / SERVER_MARKER_FILENAME
        if not marker.is_file():
            return cand_root
        try:
            mdata = json.loads(marker.read_text(encoding="utf-8"))
        except Exception:
            mdata = {}
        if not isinstance(mdata, dict) or not mdata.get("cluster_id") or _slugify_profile(str(mdata.get("cluster_id") or "")) == slug:
            return cand_root
    return base_dir / f"{slug}-{uuid.uuid4().hex[:6]}"


def validate_target_server_dir(
    cfg: dict[str, Any],
    raw_path: str | Path,
) -> tuple[bool, str, Path | None]:
    """Validate that a target path for `mcserver set-path` is a real, non-protected Minecraft server folder."""
    s = str(raw_path or "").strip()
    if not s:
        return False, "Missing server folder path.", None
    try:
        cand = Path(s).expanduser().resolve()
    except OSError as exc:
        return False, f"Invalid server folder path: {exc}", None
    if not cand.is_dir():
        return False, f"Server folder not found: {cand}", None

    anchor = Path(cand.anchor) if cand.anchor else Path("/")
    if cand == anchor or len(cand.parts) <= 2:
        return False, f"Refusing unsafe root/top-level directory: {cand}", None

    home = Path(os.path.realpath(Path.home()))
    protected_user_names = {
        "desktop", "documents", "downloads", "pictures", "videos",
        "music", "public", "templates", "games",
    }
    protected_dirs = {
        home,
        home.parent,
        get_base_state_dir().resolve(),
        Path("/tmp"),
        Path("/var"),
        Path("/usr"),
        Path("/etc"),
        Path("/opt"),
        Path("/home"),
        Path("/root"),
    }
    for env_k in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA", "APPDATA"):
        ev = str(os.environ.get(env_k) or "").strip()
        if ev:
            try:
                protected_dirs.add(Path(os.path.realpath(ev)))
            except OSError:
                pass
    cand_real = Path(os.path.realpath(cand))
    if cand_real in protected_dirs or (cand_real.parent == home and cand_real.name.lower() in protected_user_names):
        return False, f"Refusing protected personal/system folder: {cand}", None

    cand_key = os.path.normcase(str(cand_real))
    cur_prof = str(cfg.get("profile_name") or "").strip()
    try:
        for prof in list_server_profiles():
            if cur_prof and prof.get("profile") == cur_prof:
                continue
            od = str((prof.get("config") or {}).get("server_dir") or "").strip()
            if od and os.path.normcase(os.path.realpath(Path(od).expanduser())) == cand_key:
                return False, f"Folder belongs to another server profile ('{prof.get('profile')}').", None
    except Exception:
        pass

    marker_p = cand / SERVER_MARKER_FILENAME
    if marker_p.is_file():
        try:
            mdata = json.loads(marker_p.read_text(encoding="utf-8"))
        except Exception:
            mdata = {}
        if isinstance(mdata, dict):
            m_cid = str(mdata.get("cluster_id") or "").strip()
            m_uid = str(mdata.get("server_uid") or "").strip()
            my_cid = str(cfg.get("cluster_id") or "").strip()
            my_uid = str(cfg.get("server_uid") or "").strip()
            if m_cid and my_cid and m_cid != my_cid:
                return False, f"Folder belongs to a different cluster ('{m_cid}').", None
            if m_uid and my_uid and m_uid != my_uid:
                return False, f"Folder belongs to a different server instance ('{m_uid}').", None

    if not (cand / "server.properties").is_file():
        return (
            False,
            f"Refused: '{cand}' does not contain server.properties (must point to an existing Minecraft server directory).",
            None,
        )

    return True, "OK", cand


def apply_moved_server_dir(cfg: dict[str, Any], new_server_dir: Path) -> dict[str, Any]:
    """Update cfg['server_dir'], smp_root, and any colocated backups_dir after verifying a moved folder."""
    old_srv_raw = Path(str(cfg.get("server_dir") or "")).expanduser()
    old_smp_raw = Path(str(cfg.get("smp_root") or "")).expanduser()
    old_bkp_raw = Path(str(cfg.get("backups_dir") or "")).expanduser()
    new_srv = Path(new_server_dir).expanduser().resolve()
    cfg["server_dir"] = str(new_srv)

    try:
        old_srv_abs = Path(os.path.abspath(os.fspath(old_srv_raw)))
        old_smp_abs = Path(os.path.abspath(os.fspath(old_smp_raw)))
        old_bkp_abs = Path(os.path.abspath(os.fspath(old_bkp_raw)))

        new_smp = None
        if old_srv_abs == old_smp_abs:
            new_smp = new_srv
        elif old_smp_abs in old_srv_abs.parents:
            rel_srv = old_srv_abs.relative_to(old_smp_abs)
            up_idx = len(rel_srv.parts) - 1
            if up_idx < len(new_srv.parents):
                new_smp = new_srv.parents[up_idx]
        elif not old_smp_raw.is_dir():
            new_smp = new_srv.parent

        if new_smp is not None:
            cfg["smp_root"] = str(new_smp)
            if old_smp_abs in old_bkp_abs.parents and not old_bkp_raw.is_dir():
                rel_bkp = old_bkp_abs.relative_to(old_smp_abs)
                cfg["backups_dir"] = str(new_smp / rel_bkp)
    except Exception:
        pass

    saved = save_cluster_config(cfg)
    ensure_server_marker(saved)
    return saved
