#!/usr/bin/env bash
set -euo pipefail

SHARE_BASE="${XDG_DATA_HOME:-$HOME/.local/share}/mc-host-manager"
STATE_BASE="${XDG_STATE_HOME:-$HOME/.local/state}/mc-host-manager"
LOCAL_BIN="${MCH_LOCAL_BIN:-$HOME/.local/bin}"
SYSTEMD_USER_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
CFG_PATH="$STATE_BASE/cluster_config.json"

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

def is_safe_delete_dir(raw_path: str) -> Path | None:
    s = str(raw_path or "").strip()
    if not s:
        return None
    p = Path(os.path.realpath(os.path.expanduser(s)))
    if len(p.parts) <= 2:
        return None
    if p in system_protected:
        return None
    if p.parent == home_dir and p.name.lower() in protected_names:
        return None
    return p

cfg_files = [state_base / "cluster_config.json"]
if (state_base / "profiles").is_dir():
    cfg_files.extend(sorted((state_base / "profiles").glob("*/cluster_config.json")))

seen = set()
raw_candidates = []
for cf in cfg_files:
    if not cf.is_file():
        continue
    try:
        data = json.loads(cf.read_text(encoding="utf-8"))
    except Exception:
        continue
    for key in ("server_dir", "backups_dir"):
        val = str(data.get(key) or "").strip()
        if val:
            raw_candidates.append(val)

if not raw_candidates:
    default_root = home_dir / "Games" / "minecraft" / "my_mc_server"
    raw_candidates = [str(default_root / "server"), str(default_root / "backups")]

for cand in raw_candidates:
    safe_p = is_safe_delete_dir(cand)
    if safe_p is None:
        print(f"SKIP_UNSAFE:{cand}")
        continue
    key = str(safe_p)
    if key not in seen and safe_p.exists():
        seen.add(key)
        print(f"DEL:{key}")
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
    local pat_list='fabric-server-launch\.jar|cardboard-server|paper.*\.jar|purpur.*\.jar|forge.*\.jar|neoforge.*\.jar|minecraft_server.*\.jar|server\.jar'
    [[ -n "$extra_jars" ]] && pat_list="${pat_list}|${extra_jars}"
    local jar_regex="-jar[[:space:]]+.*(${pat_list})|unix_args\.txt"

    if pgrep -f "$jar_regex" >/dev/null 2>&1; then
        return 1
    fi

    local pt
    if command -v ss >/dev/null 2>&1; then
        for pt in $ports; do
            if ss -tuln 2>/dev/null | grep -qE "[:.]$pt[[:space:]]"; then
                return 1
            fi
        done
    elif command -v python3 >/dev/null 2>&1; then
        if ! python3 - "$ports" <<'PY' 2>/dev/null; then
import socket, sys
for p in sys.argv[1].split():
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

echo "[1/4] Stopping & removing mc-host-agent systemd service..."
if command -v systemctl >/dev/null 2>&1; then
    systemctl --user disable --now mc-host-agent.service 2>/dev/null || true
    rm -f "$SYSTEMD_USER_DIR/mc-host-agent.service"
    systemctl --user daemon-reload 2>/dev/null || true
fi
pkill -f "mc_agent\.py" 2>/dev/null || true

echo "[2/4] Removing mcserver CLI & state/data directories..."
rm -f "$LOCAL_BIN/mcserver"
rm -rf "$SHARE_BASE" "$STATE_BASE"

echo "[3/4] Cleaning temp files..."
rm -rf /tmp/mch-* /tmp/mc-host-manager* 2>/dev/null || true

SAFE_DELETE_DIRS=()
for entry in "${DELETE_TARGETS[@]:-}"; do
    [[ -n "$entry" ]] || continue
    if [[ "$entry" == SKIP_UNSAFE:* ]]; then
        echo "[WARN ] Refusing unsafe DELETE-WORLD target (parent/system dir protected): ${entry#SKIP_UNSAFE:}"
    elif [[ "$entry" == DEL:* ]]; then
        SAFE_DELETE_DIRS+=("${entry#DEL:}")
    fi
done

echo "[4/4] Local Minecraft server & backup directories check:"
if (( ${#SAFE_DELETE_DIRS[@]} > 0 )); then
    for d in "${SAFE_DELETE_DIRS[@]}"; do
        echo "  - $d"
    done
    read -r -p "Delete ONLY the listed Minecraft server & backups folder(s)? Type DELETE-WORLD (or Enter to keep): " del_world || true
    if [[ "$del_world" == "DELETE-WORLD" ]]; then
        for d in "${SAFE_DELETE_DIRS[@]}"; do
            rm -rf "$d"
            echo "[ OK  ] Deleted folder: $d"
        done
    else
        echo "[ OK  ] Kept all local Minecraft server & backups folders."
    fi
else
    echo "[ OK  ] No removable local Minecraft server/backups folders found."
fi

echo
echo "[ OK  ] passmyworld-cli Linux uninstall complete."
