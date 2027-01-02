#!/usr/bin/env bash
set -euo pipefail

SHARE_BASE="${XDG_DATA_HOME:-$HOME/.local/share}/mc-host-manager"
STATE_BASE="${XDG_STATE_HOME:-$HOME/.local/state}/mc-host-manager"
LOCAL_BIN="${MCH_LOCAL_BIN:-$HOME/.local/bin}"
SYSTEMD_USER_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"

# Collect explicit server_dir / backups_dir targets across all profiles before STATE_BASE is deleted.
DELETE_TARGETS=()
if command -v python3 >/dev/null 2>&1; then
    while IFS= read -r target_line; do
        [[ -n "$target_line" ]] && DELETE_TARGETS+=("$target_line")
    done < <(python3 - "$STATE_BASE" "$SHARE_BASE" "$HOME" <<'PY' 2>/dev/null || true
import json, os, sys
from pathlib import Path

state_base = Path(sys.argv[1]).resolve()
share_base = Path(sys.argv[2]).resolve()
home_dir = Path(os.path.realpath(sys.argv[3]))

protected_names = {
    "desktop", "documents", "downloads", "pictures", "videos",
    "music", "public", "templates", "games",
}
system_protected = {
    home_dir,
    home_dir.parent,
    state_base,
    state_base.parent,
    share_base,
    share_base.parent,
    Path("/"),
    Path("/home"),
    Path("/root"),
    Path("/tmp"),
    Path("/var"),
    Path("/usr"),
    Path("/etc"),
    Path("/opt"),
}

system_prefixes = (
    Path("/usr"), Path("/var"), Path("/etc"), Path("/opt"),
    Path("/boot"), Path("/lib"), Path("/bin"), Path("/sbin"),
)
hidden_protected = {".config", ".local", ".ssh", ".gnupg", ".cache"}

def is_safe_delete_dir(raw_path: str) -> Path | None:
    s = str(raw_path or "").strip()
    if not s:
        return None
    p = Path(os.path.realpath(os.path.expanduser(s)))
    if len(p.parts) <= 2:
        return None
    if p in system_protected or any(p == sp or sp in p.parents for sp in system_prefixes):
        return None
    if p == home_dir or p in home_dir.parents or p in state_base.parents or p in share_base.parents:
        return None
    if p.parent == home_dir and (p.name.lower() in protected_names or p.name.lower() in hidden_protected):
        return None
    if home_dir.parent.name == "home" and home_dir.parent in p.parents and home_dir not in p.parents and p != home_dir:
        return None
    return p

cfg_files = [state_base / "cluster_config.json"]
if (state_base / "profiles").is_dir():
    cfg_files.extend(sorted((state_base / "profiles").glob("*/cluster_config.json")))

seen_srv = set()
seen_bkp = set()
raw_srv = []
raw_bkp = []
for cf in cfg_files:
    if not cf.is_file():
        continue
    try:
        data = json.loads(cf.read_text(encoding="utf-8"))
    except Exception:
        continue
    sv = str(data.get("server_dir") or "").strip()
    bk = str(data.get("backups_dir") or "").strip()
    if sv:
        raw_srv.append(sv)
    if bk:
        raw_bkp.append(bk)

if not raw_srv and not raw_bkp:
    default_root = home_dir / "Games" / "minecraft" / "my_mc_server"
    raw_srv = [str(default_root / "server")]
    raw_bkp = [str(default_root / "backups")]

for kind_tag, raw_list, seen_set in (
    ("DEL_SRV", raw_srv, seen_srv),
    ("DEL_BKP", raw_bkp, seen_bkp),
):
    for cand in raw_list:
        safe_p = is_safe_delete_dir(cand)
        if safe_p is None:
            print(f"SKIP_UNSAFE:{cand}")
            continue
        key = str(safe_p)
        if key not in seen_set and safe_p.exists():
            seen_set.add(key)
            print(f"{kind_tag}:{key}")
PY
)
fi

echo
echo "================================================================"
echo "  passmyworld-cli - Complete Linux Uninstall & Cleanup"
echo "================================================================"
echo "This will remove:"
echo "  - mc-host-agent.service & running mc_agent.py"
echo "  - $LOCAL_BIN/mcserver"
echo "  - $SHARE_BASE and $STATE_BASE (config, tokens, portable Java)"
echo
read -r -p "Type YES to uninstall passmyworld-cli: " confirm
if [[ "$confirm" != "YES" ]]; then
    echo "Cancelled."
    exit 0
fi

# Safety check: refuse if ANY configured Minecraft port or server process is active locally
check_running_mc_server() {
    local meta_out="25565|||"
    if command -v python3 >/dev/null 2>&1 && [[ -d "$STATE_BASE" ]]; then
        meta_out=$(python3 - "$STATE_BASE" <<'PY' 2>/dev/null || echo "25565|||"
import json, re, sys
from pathlib import Path
base = Path(sys.argv[1])
ports = {"25565"}
jars = []
for p in [base / "cluster_config.json", *base.glob("profiles/*/cluster_config.json")]:
    if p.is_file():
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            if d.get("mc_port"):
                ports.add(str(int(d["mc_port"])))
            j = str(d.get("server_jar") or "").strip()
            if j and j not in jars:
                jars.append(re.escape(j))
        except Exception:
            pass
print(" ".join(sorted(ports)) + "|||" + "|".join(jars))
PY
)
    fi

    local ports="${meta_out%%|||*}"
    local extra_jars="${meta_out#*|||}"
    local pat_list='fabric-server-launch\.jar|quilt-server-launch\.jar|cardboard-server|paper.*\.jar|purpur.*\.jar|folia.*\.jar|pufferfish.*\.jar|leaves.*\.jar|leaf.*\.jar|quilt.*\.jar|forge.*\.jar|neoforge.*\.jar|mohist.*\.jar|arclight.*\.jar|catserver.*\.jar|magma.*\.jar|banner.*\.jar|sponge.*\.jar|spigot.*\.jar|minecraft_server.*\.jar|server\.jar'
    [[ -n "$extra_jars" ]] && pat_list="${pat_list}|${extra_jars}"
    local jar_regex="-jar[[:space:]]+.*(${pat_list})|unix_args\.txt|user_jvm_args\.txt"

    local java_procs
    java_procs="$(pgrep -a -x java 2>/dev/null || true)"
    if [[ -n "$java_procs" ]] && grep -qE -- "$jar_regex" <<<"$java_procs"; then
        return 1
    fi

    local pt ss_out apid
    if command -v ss >/dev/null 2>&1; then
        ss_out="$(ss -tulnp 2>/dev/null || true)"
        for apid in $(pgrep -f 'mc_agent\.py' 2>/dev/null || true); do
            ss_out="$(grep -vF "pid=${apid}," <<<"$ss_out" || true)"
        done
        for pt in $ports; do
            if grep -qE "[:.]${pt}([[:space:]]|$)" <<<"$ss_out"; then
                return 1
            fi
        done
    elif command -v python3 >/dev/null 2>&1; then
        if ! python3 - "$ports" "${STATE_BASE:-${XDG_STATE_HOME:-$HOME/.local/state}/mc-host-manager}" <<'PY' 2>/dev/null; then
import json, os, pathlib, socket, sys
wake_ports = set()
base = pathlib.Path(sys.argv[2])
for stamp in [base / ".mc-wake-proxy.json", *base.glob("profiles/*/.mc-wake-proxy.json")]:
    try:
        if not stamp.is_file():
            continue
        d = json.loads(stamp.read_text(encoding="utf-8", errors="replace"))
        pid = int(d.get("pid") or 0)
        port = int(d.get("port") or 0)
        if pid > 0 and port > 0:
            os.kill(pid, 0)
            wake_ports.add(port)
    except Exception:
        pass
for p in sys.argv[1].split():
    if int(p) in wake_ports:
        continue
    try:
        with socket.create_connection(("127.0.0.1", int(p)), timeout=0.25):
            sys.exit(1)
    except OSError:
        pass
sys.exit(0)
PY
            return 1
        fi
    fi
    return 0
}

if ! check_running_mc_server; then
    echo "[FAIL] Minecraft server is currently RUNNING on this PC!" >&2
    echo "Run 'mcserver off' first so your latest world uploads to Cloud before uninstalling." >&2
    exit 1
fi

PAUSED_PROFS=""
if command -v python3 >/dev/null 2>&1 && [[ -d "$STATE_BASE" ]]; then
    PAUSED_PROFS="$(python3 - "$STATE_BASE" <<'PY' 2>/dev/null
import json, sys
from pathlib import Path
base = Path(sys.argv[1])
paused = []
for p in [base / "cluster_ownership.json", *sorted((base / "profiles").glob("*/cluster_ownership.json"))]:
    if p.is_file():
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            if str(d.get("mc_state") or "") == "paused":
                paused.append(p.parent.name if p.parent != base else "default")
        except Exception:
            pass
if paused:
    print(", ".join(paused))
PY
)"
fi
if [[ -n "$PAUSED_PROFS" ]]; then
    echo "[FAIL] Server is currently PAUSED with providers active ($PAUSED_PROFS)!" >&2
    echo "Run 'mcserver off' first before uninstalling." >&2
    exit 1
fi

echo "[1/4] Stopping & removing mc-host-agent systemd service..."
if command -v systemctl >/dev/null 2>&1; then
    systemctl --user disable --now mc-host-agent.service 2>/dev/null || true
    rm -f "$SYSTEMD_USER_DIR/mc-host-agent.service"
    systemctl --user daemon-reload 2>/dev/null || true
fi
pkill -f "$SHARE_BASE/repo/mc_agent\.py" 2>/dev/null || true
RESOLVED_REPO_INSTALL="$(realpath -m "$SHARE_BASE/repo" 2>/dev/null || readlink -f "$SHARE_BASE/repo" 2>/dev/null || printf '%s' "$SHARE_BASE/repo")"
if [[ -n "$RESOLVED_REPO_INSTALL" && "$RESOLVED_REPO_INSTALL" != "$SHARE_BASE/repo" ]]; then
    pkill -f "$RESOLVED_REPO_INSTALL/mc_agent\.py" 2>/dev/null || true
fi

echo "[2/4] Removing mcserver CLI & state/data directories..."
rm -f "$LOCAL_BIN/mcserver" "$LOCAL_BIN/passmyworld-launch"
XDG_DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}"
rm -f "$XDG_DATA_DIR/icons/hicolor/512x512/apps/passmyworld.png" "$XDG_DATA_DIR/applications/passmyworld.desktop"
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$XDG_DATA_DIR/applications" 2>/dev/null || true
rm -rf "$SHARE_BASE" "$STATE_BASE"

echo "[3/4] Cleaning temp files..."
find "${TMPDIR:-/tmp}" -maxdepth 1 -user "$(id -u)" \( -name 'mch-update-*' -o -name 'mch-temurin25-*' -o -name 'mc-host-manager*' \) -exec rm -rf -- {} + 2>/dev/null || true

SAFE_SERVER_DIRS=()
SAFE_BACKUP_DIRS=()
for entry in "${DELETE_TARGETS[@]:-}"; do
    [[ -n "$entry" ]] || continue
    if [[ "$entry" == SKIP_UNSAFE:* ]]; then
        echo "[WARN ] Refusing unsafe DELETE-WORLD target (parent/system dir protected): ${entry#SKIP_UNSAFE:}"
    elif [[ "$entry" == DEL_SRV:* ]]; then
        SAFE_SERVER_DIRS+=("${entry#DEL_SRV:}")
    elif [[ "$entry" == DEL_BKP:* ]]; then
        SAFE_BACKUP_DIRS+=("${entry#DEL_BKP:}")
    fi
done

echo "[4/4] Local Minecraft server & backup directories check:"
if (( ${#SAFE_SERVER_DIRS[@]} > 0 || ${#SAFE_BACKUP_DIRS[@]} > 0 )); then
    for d in "${SAFE_SERVER_DIRS[@]:-}"; do
        [[ -n "$d" ]] && echo "  - Server folder: $d"
    done
    for d in "${SAFE_BACKUP_DIRS[@]:-}"; do
        [[ -n "$d" ]] && echo "  - Backup archives in: $d (unrelated files preserved)"
    done
    read -r -p "Delete ONLY the listed Minecraft server folder(s) and passmyworld-cli backup archives? Type DELETE-WORLD (or Enter to keep): " del_world || true
    if [[ "$del_world" == "DELETE-WORLD" ]]; then
        for d in "${SAFE_SERVER_DIRS[@]:-}"; do
            [[ -n "$d" ]] || continue
            rm -rf "$d"
            echo "[ OK  ] Deleted server folder: $d"
        done
        for d in "${SAFE_BACKUP_DIRS[@]:-}"; do
            [[ -n "$d" && -d "$d" ]] || continue
            shopt -s nullglob
            for bf in "$d"/minecraft-server-*.tar.gz "$d"/minecraft-server-*.tar.gz.sha256 \
                      "$d"/diff-backup-*.tar.gz "$d"/diff-backup-*.tar.gz.sha256 \
                      "$d"/pre-sync-delta-*.tar.gz "$d"/pre-sync-delta-*.tar.gz.sha256 \
                      "$d"/backup_*.zip "$d"/backup_*.zip.sha256 \
                      "$d"/.minecraft-server-*.index.json; do
                rm -f "$bf"
            done
            for btmp in "$d"/.mcserver-*; do
                rm -rf "$btmp"
            done
            shopt -u nullglob
            rmdir "$d" 2>/dev/null || true
            if [[ -d "$d" ]]; then
                echo "[ OK  ] Deleted passmyworld-cli archives in $d (unrelated files preserved)."
            else
                echo "[ OK  ] Deleted backup folder: $d"
            fi
        done
    else
        echo "[ OK  ] Kept all local Minecraft server & backups folders."
    fi
else
    echo "[ OK  ] No removable local Minecraft server/backups folders found."
fi

echo
echo "[ OK  ] passmyworld-cli Linux uninstall complete."
