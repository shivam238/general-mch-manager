#!/usr/bin/env bash
set -euo pipefail

# Unified 1-click Linux Installer & Auto-Updater for passmyworld-cli.
# - First run on a new PC: downloads latest repo, runs setup + wizard automatically.
# - Any later run: updates code & CLI atomically while preserving configs, tokens, worlds, and backups.

BRANCH="${MCH_UPDATE_BRANCH:-main}"
GITHUB_REPO="${MCH_GITHUB_REPO:-shivam238/passmyworld-cli}"
SOURCE_OVERRIDE=""
NO_RESTART=0
FORCE_INSTALL=0
INSTALL_ARGS=()
SCRIPT_PATH="${BASH_SOURCE[0]:-$0}"
SCRIPT_NAME="$(basename "${SCRIPT_PATH:-passmyworld-linux.sh}")"
[[ -z "$SCRIPT_NAME" || "$SCRIPT_NAME" == "bash" || "$SCRIPT_NAME" == "-bash" ]] && SCRIPT_NAME="passmyworld-linux.sh"

while (( $# > 0 )); do
    case "$1" in
        --branch)
            (( $# >= 2 )) || { echo "[FAIL] Missing value for --branch" >&2; exit 2; }
            BRANCH="$2"; shift 2 ;;
        --source)
            (( $# >= 2 )) || { echo "[FAIL] Missing value for --source" >&2; exit 2; }
            SOURCE_OVERRIDE="$2"; shift 2 ;;
        --no-restart) NO_RESTART=1; shift ;;
        --install) FORCE_INSTALL=1; shift ;;
        -h|--help)
            echo "Usage: bash $SCRIPT_NAME [--branch main] [--source <dir-or-archive>] [--install] [--no-restart]"
            echo "First run installs passmyworld-cli + runs Setup Wizard. Subsequent runs update in-place."
            exit 0
            ;;
        *) INSTALL_ARGS+=("$1"); shift ;;
    esac
done

if [[ ! "$BRANCH" =~ ^[A-Za-z0-9._/-]+$ || "$BRANCH" == *".."* || "$BRANCH" == *"//"* || "$BRANCH" == -* || "$BRANCH" == /* || "$BRANCH" == */ || "$BRANCH" == *.lock ]]; then
    echo "[FAIL] Invalid branch name: $BRANCH" >&2
    exit 2
fi

SCRIPT_DIR=""
if [[ -n "$SCRIPT_PATH" && -f "$SCRIPT_PATH" ]]; then
    SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
fi

SHARE_BASE="${XDG_DATA_HOME:-$HOME/.local/share}/mc-host-manager"
STATE_BASE="${XDG_STATE_HOME:-$HOME/.local/state}/mc-host-manager"
LOCAL_BIN="${MCH_LOCAL_BIN:-$HOME/.local/bin}"
SYSTEMD_USER_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
REPO_INSTALL="$SHARE_BASE/repo"

ALREADY_INSTALLED=0
if (( FORCE_INSTALL == 0 )) && [[ -f "$STATE_BASE/cluster_config.json" || -d "$STATE_BASE/profiles" ]]; then
    ALREADY_INSTALLED=1
fi

echo
echo "=========================================================="
if (( ALREADY_INSTALLED == 1 )); then
    echo "  passmyworld-cli — Linux Updater"
else
    echo "  passmyworld-cli — Linux 1-Click Installer"
fi
echo "=========================================================="

# 1. Safety guard: ALWAYS refuse if a Minecraft server or configured MC port is active (even with --install)
check_ports_and_java() {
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

if ! check_ports_and_java; then
    echo "[FAIL] Minecraft server is currently RUNNING on this PC." >&2
    echo "Run 'mcserver off' first so your world saves & syncs before continuing." >&2
    exit 1
fi

check_paused_profiles() {
    command -v python3 >/dev/null 2>&1 || return 0
    [[ -d "$STATE_BASE" ]] || return 0
    python3 - "$STATE_BASE" <<'PY' 2>/dev/null || return 1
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
    sys.exit(1)
PY
}

PAUSED_PROFS="$(check_paused_profiles)" || {
    echo "[FAIL] Server is currently PAUSED with providers active (${PAUSED_PROFS:-profile})." >&2
    echo "Run 'mcserver off' first to stop remaining providers and sync before updating." >&2
    exit 1
}

resolve_active_agent_port() {
    python3 - "$STATE_BASE" <<'PY' 2>/dev/null || echo "7842"
import json, sys
from pathlib import Path
base = Path(sys.argv[1])
cfg_paths = []
active_f = base / "active_profile.txt"
if active_f.is_file():
    slug = active_f.read_text(encoding="utf-8", errors="replace").strip()
    if slug:
        cfg_paths.append(base / "profiles" / slug / "cluster_config.json")
cfg_paths.append(base / "cluster_config.json")
prof_dir = base / "profiles"
if prof_dir.is_dir():
    cfg_paths.extend(sorted(prof_dir.glob("*/cluster_config.json")))
for p in cfg_paths:
    if p.is_file():
        try:
            port = int(json.loads(p.read_text(encoding="utf-8")).get("agent_port") or 0)
            if port > 0:
                print(port)
                sys.exit(0)
        except Exception:
            pass
print(7842)
PY
}

wait_for_agent_ping() {
    command -v python3 >/dev/null 2>&1 || return 0
    local port timeout_s
    port="$(resolve_active_agent_port)"
    timeout_s="${MCH_AGENT_PING_TIMEOUT:-8.0}"
    python3 - "$port" "$timeout_s" <<'PY' 2>/dev/null
import sys, time, urllib.request
port = int(sys.argv[1])
timeout_s = max(0.5, float(sys.argv[2]))
url = f"http://127.0.0.1:{port}/v1/cluster/ping"
deadline = time.monotonic() + timeout_s
ready = False
while time.monotonic() < deadline:
    try:
        with urllib.request.urlopen(url, timeout=0.8) as resp:
            if resp.status == 200:
                ready = True
                break
    except Exception:
        pass
    time.sleep(0.3)
if not ready:
    sys.exit(1)
# Brief follow-up check so an immediate post-startup crash still triggers rollback before .bak removal
time.sleep(min(1.0, max(0.2, timeout_s * 0.25)))
try:
    with urllib.request.urlopen(url, timeout=1.0) as resp:
        sys.exit(0 if resp.status == 200 else 1)
except Exception:
    sys.exit(1)
PY
}

restart_agent() {
    if command -v systemctl >/dev/null 2>&1 && [[ -f "$SYSTEMD_USER_DIR/mc-host-agent.service" ]]; then
        systemctl --user daemon-reload 2>/dev/null || true
        if systemctl --user restart mc-host-agent.service >/dev/null 2>&1; then
            wait_for_agent_ping && return 0
            return 1
        fi
    fi
    if command -v python3 >/dev/null 2>&1 && [[ -f "$REPO_INSTALL/mc_cli.py" ]]; then
        if python3 "$REPO_INSTALL/mc_cli.py" agent start >/dev/null 2>&1; then
            wait_for_agent_ping && return 0
        fi
    fi
    return 1
}

restart_extra_profiles() {
    local slug
    command -v python3 >/dev/null 2>&1 && [[ -f "$REPO_INSTALL/mc_cli.py" ]] || return 0
    for slug in "${RUNNING_EXTRA_PROFILES[@]:-}"; do
        [[ -n "$slug" ]] || continue
        python3 "$REPO_INSTALL/mc_cli.py" --server "$slug" agent start >/dev/null 2>&1 || true
    done
}

# 2. Fetch or locate latest source into verified staging directory
TMP_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/mch-update-XXXXXX")"
AGENT_STOPPED_FOR_UPDATE=0
SWAP_PENDING_BACKUP=0
RUNNING_EXTRA_PROFILES=()

cleanup() {
    local rc=$?
    if (( rc != 0 && SWAP_PENDING_BACKUP == 1 )) && [[ -d "${REPO_INSTALL}.bak" ]]; then
        echo "[WARN ] Update failed after swap; rolling back to previous version..." >&2
        rm -rf "$REPO_INSTALL" 2>/dev/null || true
        mv "${REPO_INSTALL}.bak" "$REPO_INSTALL" 2>/dev/null || true
        if [[ -f "$REPO_INSTALL/linux/mcserver" ]]; then
            install -m 755 "$REPO_INSTALL/linux/mcserver" "$LOCAL_BIN/mcserver" 2>/dev/null || true
        fi
        if [[ -f "$REPO_INSTALL/linux/passmyworld-launch.sh" ]]; then
            install -m 755 "$REPO_INSTALL/linux/passmyworld-launch.sh" "$LOCAL_BIN/passmyworld-launch" 2>/dev/null || true
        fi
    fi
    rm -rf "$TMP_STAGE" "${REPO_INSTALL}.new" 2>/dev/null || true
    if (( AGENT_STOPPED_FOR_UPDATE == 1 && NO_RESTART == 0 )) && [[ -f "$REPO_INSTALL/mc_cli.py" ]]; then
        echo "[WARN ] Attempting to restore mc-host-agent after interruption..." >&2
        restart_agent || true
        restart_extra_profiles || true
    fi
    return "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

extract_archive_to() {
    local arc="$1"
    local dest="$2"
    mkdir -p "$dest"
    case "${arc,,}" in
        *.zip)
            if command -v unzip >/dev/null 2>&1; then
                unzip -q "$arc" -d "$dest"
            elif command -v python3 >/dev/null 2>&1; then
                python3 -m zipfile -e "$arc" "$dest"
            else
                echo "[FAIL] Need unzip or python3 to extract '$arc'." >&2
                return 1
            fi
            ;;
        *)
            tar -xf "$arc" -C "$dest"
            ;;
    esac
}

STAGED_SRC=""
COMMIT_LABEL=""
COMMIT_FULL_SHA=""
GIT_FAST_FORWARD=0

fetch_github_archive() {
    local tar_url="https://github.com/${GITHUB_REPO}/archive/refs/heads/${BRANCH}.tar.gz"
    echo "[FETCH] Downloading latest '$BRANCH' from GitHub..."
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$tar_url" -o "$TMP_STAGE/main.tar.gz"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$TMP_STAGE/main.tar.gz" "$tar_url"
    else
        echo "[FAIL] Need curl, wget, or git to fetch passmyworld-cli from GitHub." >&2
        return 1
    fi
    extract_archive_to "$TMP_STAGE/main.tar.gz" "$TMP_STAGE/ext"
    STAGED_SRC="$(find "$TMP_STAGE/ext" -mindepth 1 -maxdepth 2 -name mc_cli.py -exec dirname {} \; | head -n 1)"
}

if [[ -n "$SOURCE_OVERRIDE" ]]; then
    if [[ -d "$SOURCE_OVERRIDE" ]]; then
        echo "[FETCH] Using local source directory: $SOURCE_OVERRIDE"
        if [[ -d "$SOURCE_OVERRIDE/.git" ]] && command -v git >/dev/null 2>&1; then
            COMMIT_FULL_SHA="$(git -C "$SOURCE_OVERRIDE" rev-parse HEAD 2>/dev/null || true)"
            COMMIT_LABEL="$(git -C "$SOURCE_OVERRIDE" rev-parse --short HEAD 2>/dev/null || true)"
        fi
        STAGED_SRC="$TMP_STAGE/src"
        mkdir -p "$STAGED_SRC"
        cp -a "$SOURCE_OVERRIDE/." "$STAGED_SRC/"
    elif [[ -f "$SOURCE_OVERRIDE" ]]; then
        echo "[FETCH] Extracting archive: $SOURCE_OVERRIDE"
        extract_archive_to "$SOURCE_OVERRIDE" "$TMP_STAGE/ext"
        if [[ -f "$TMP_STAGE/ext/mc_cli.py" ]]; then
            STAGED_SRC="$TMP_STAGE/ext"
        else
            STAGED_SRC="$(find "$TMP_STAGE/ext" -mindepth 1 -maxdepth 2 -name mc_cli.py -exec dirname {} \; | head -n 1)"
        fi
    else
        echo "[FAIL] Source path not found: $SOURCE_OVERRIDE" >&2
        exit 1
    fi
elif (( ALREADY_INSTALLED == 1 )) && [[ -d "$REPO_INSTALL/.git" ]] && command -v git >/dev/null 2>&1; then
    # Installed repo is git-managed; Step 3B backs it up and fast-forwards (falling back to GitHub archive on error).
    GIT_FAST_FORWARD=1
elif (( ALREADY_INSTALLED == 1 )) && [[ -n "$SCRIPT_DIR" && -d "$SCRIPT_DIR/.git" && "$SCRIPT_DIR" == "$REPO_INSTALL" ]] && command -v git >/dev/null 2>&1; then
    GIT_FAST_FORWARD=1
fi

if (( GIT_FAST_FORWARD == 0 )) && [[ -z "$STAGED_SRC" ]]; then
    fetch_github_archive
fi

if (( GIT_FAST_FORWARD == 0 )); then
    if [[ -z "$STAGED_SRC" || ! -f "$STAGED_SRC/mc_cli.py" || ! -f "$STAGED_SRC/mc_agent.py" || ! -f "$STAGED_SRC/utils/cluster_state.py" ]]; then
        echo "[FAIL] Package verification failed: staged files missing mc_cli.py / mc_agent.py / utils/." >&2
        exit 1
    fi
fi

# 3A. Fresh install path: delegate to staged linux/install-linux.sh + wizard
if (( ALREADY_INSTALLED == 0 )); then
    if [[ ! -f "$STAGED_SRC/linux/install-linux.sh" ]]; then
        echo "[FAIL] Missing linux/install-linux.sh in staged package." >&2
        exit 1
    fi
    echo "[SETUP] Fresh system detected — launching installer..."
    bash "$STAGED_SRC/linux/install-linux.sh" "${INSTALL_ARGS[@]}"
    echo "[ OK  ] Keep this launcher script! Run it anytime later to update in one step."
    exit 0
fi

# 3B. Existing install path: snapshot active profile agents, stop, pre-check, atomic swap, keep .bak until agent restarts
if (( NO_RESTART == 0 )); then
    if command -v python3 >/dev/null 2>&1 && [[ -d "$STATE_BASE/profiles" ]]; then
        while IFS= read -r ps_slug; do
            [[ -n "$ps_slug" ]] && RUNNING_EXTRA_PROFILES+=("$ps_slug")
        done < <(python3 - "$STATE_BASE" <<'PY' 2>/dev/null || true
import json, sys, urllib.request
from pathlib import Path
base = Path(sys.argv[1])
active_f = base / "active_profile.txt"
active = active_f.read_text(encoding="utf-8", errors="replace").strip() if active_f.is_file() else ""
for p in sorted((base / "profiles").glob("*/cluster_config.json")):
    slug = p.parent.name
    if slug == active:
        continue
    try:
        port = int(json.loads(p.read_text(encoding="utf-8")).get("agent_port") or 0)
        if not port:
            continue
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/cluster/ping", timeout=0.6) as resp:
            if resp.status == 200:
                print(slug)
    except Exception:
        pass
PY
)
    fi
    AGENT_STOPPED_FOR_UPDATE=1
    if command -v systemctl >/dev/null 2>&1 && systemctl --user list-unit-files mc-host-agent.service >/dev/null 2>&1; then
        systemctl --user stop mc-host-agent.service 2>/dev/null || true
    fi
    pkill -f "$REPO_INSTALL/mc_agent\.py" 2>/dev/null || true
    RESOLVED_REPO_INSTALL="$(realpath -m "$REPO_INSTALL" 2>/dev/null || readlink -f "$REPO_INSTALL" 2>/dev/null || printf '%s' "$REPO_INSTALL")"
    if [[ -n "$RESOLVED_REPO_INSTALL" && "$RESOLVED_REPO_INSTALL" != "$REPO_INSTALL" ]]; then
        pkill -f "$RESOLVED_REPO_INSTALL/mc_agent\.py" 2>/dev/null || true
    fi
fi

mkdir -p "$SHARE_BASE" "$LOCAL_BIN"

SAME_DIR=0
if (( GIT_FAST_FORWARD == 0 )) && [[ -n "$STAGED_SRC" && -d "$REPO_INSTALL" ]] && [[ "$(cd "$STAGED_SRC" && pwd)" == "$(cd "$REPO_INSTALL" && pwd)" ]]; then
    SAME_DIR=1
fi

verify_staged_python() {
    local dir="$1"
    command -v python3 >/dev/null 2>&1 || return 0
    python3 - "$dir" <<'PY'
import py_compile, sys
from pathlib import Path
root = Path(sys.argv[1])
targets = [root / "mc_cli.py", root / "mc_agent.py", root / "setup_wizard.py"]
for sub in ("utils",):
    d = root / sub
    if d.is_dir():
        targets.extend(sorted(d.glob("*.py")))
for t in targets:
    if t.is_file():
        py_compile.compile(str(t), doraise=True)
PY
}

atomic_swap_repo() {
    local src_dir="$1"
    local new_dir="${REPO_INSTALL}.new"
    local bak_dir="${REPO_INSTALL}.bak"
    rm -rf "$new_dir" "$bak_dir"
    mkdir -p "$new_dir"
    cp -a "$src_dir/." "$new_dir/"
    rm -rf "$new_dir/.git" 2>/dev/null || true
    if [[ ! -f "$new_dir/mc_cli.py" || ! -f "$new_dir/mc_agent.py" || ! -f "$new_dir/utils/cluster_state.py" ]]; then
        rm -rf "$new_dir"
        echo "[FAIL] Staged copy verification failed; existing install untouched." >&2
        return 1
    fi
    if ! verify_staged_python "$new_dir"; then
        rm -rf "$new_dir"
        echo "[FAIL] Staged Python syntax check failed; existing install untouched." >&2
        return 1
    fi
    if [[ -d "$REPO_INSTALL" ]]; then
        mv "$REPO_INSTALL" "$bak_dir"
        SWAP_PENDING_BACKUP=1
    fi
    if ! mv "$new_dir" "$REPO_INSTALL"; then
        [[ -d "$bak_dir" && ! -e "$REPO_INSTALL" ]] && mv "$bak_dir" "$REPO_INSTALL" || true
        SWAP_PENDING_BACKUP=0
        rm -rf "$new_dir" 2>/dev/null || true
        echo "[FAIL] Atomic repo swap failed; restored previous install." >&2
        return 1
    fi
}

if (( SAME_DIR == 0 )); then
    if [[ -d "$REPO_INSTALL/.git" ]] && command -v git >/dev/null 2>&1 && [[ -z "$SOURCE_OVERRIDE" ]]; then
        echo "[UPDATE] Fast-forwarding installed repo: $REPO_INSTALL"
        rm -rf "${REPO_INSTALL}.bak" 2>/dev/null || true
        cp -a "$REPO_INSTALL" "${REPO_INSTALL}.bak"
        SWAP_PENDING_BACKUP=1
        if git -C "$REPO_INSTALL" pull --ff-only -- origin "$BRANCH" 2>/dev/null; then
            if [[ ! -f "$REPO_INSTALL/mc_cli.py" || ! -f "$REPO_INSTALL/mc_agent.py" || ! -f "$REPO_INSTALL/utils/cluster_state.py" ]] || ! verify_staged_python "$REPO_INSTALL"; then
                echo "[FAIL] Updated files failed Python verification after git pull; rolling back..." >&2
                exit 1
            fi
            [[ -z "$COMMIT_FULL_SHA" ]] && COMMIT_FULL_SHA="$(git -C "$REPO_INSTALL" rev-parse HEAD 2>/dev/null || true)"
            [[ -z "$COMMIT_LABEL" ]] && COMMIT_LABEL="$(git -C "$REPO_INSTALL" rev-parse --short HEAD 2>/dev/null || true)"
        else
            echo "[FAIL] git pull --ff-only failed in $REPO_INSTALL (local changes, diverged commits, or network error)." >&2
            echo "       Refusing to overwrite your .git history or local commits with a GitHub archive." >&2
            echo "       Run 'git -C \"$REPO_INSTALL\" status' to inspect, then retry." >&2
            rm -rf "${REPO_INSTALL}.bak" 2>/dev/null || true
            SWAP_PENDING_BACKUP=0
            exit 1
        fi
    else
        echo "[UPDATE] Updating installed files atomically: $REPO_INSTALL"
        atomic_swap_repo "$STAGED_SRC"
    fi
fi

install -m 755 "$REPO_INSTALL/linux/mcserver" "$LOCAL_BIN/mcserver"
if [[ -f "$REPO_INSTALL/linux/passmyworld-launch.sh" ]]; then
    install -m 755 "$REPO_INSTALL/linux/passmyworld-launch.sh" "$LOCAL_BIN/passmyworld-launch"
fi
chmod +x "$REPO_INSTALL/update.sh" "$REPO_INSTALL/setup.sh" "$REPO_INSTALL/uninstall.sh" 2>/dev/null || true
echo "[ OK  ] Updated CLI wrapper: $LOCAL_BIN/mcserver"

XDG_DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}"
ICON_DST_DIR="$XDG_DATA_DIR/icons/hicolor/512x512/apps"
APPS_DST_DIR="$XDG_DATA_DIR/applications"
if [[ -f "$REPO_INSTALL/assets/icon.png" ]]; then
    mkdir -p "$ICON_DST_DIR" "$APPS_DST_DIR"
    install -m 644 "$REPO_INSTALL/assets/icon.png" "$ICON_DST_DIR/passmyworld.png"
    DESKTOP_EXEC="bash -lc \"'$LOCAL_BIN/mcserver' status; echo; exec bash\""
    if [[ -x "$LOCAL_BIN/passmyworld-launch" ]]; then
        if [[ "$LOCAL_BIN/passmyworld-launch" == *" "* ]]; then
            DESKTOP_EXEC="\"$LOCAL_BIN/passmyworld-launch\""
        else
            DESKTOP_EXEC="$LOCAL_BIN/passmyworld-launch"
        fi
    fi
    tmp_desk="$(mktemp "$APPS_DST_DIR/.passmyworld.desktop.XXXXXX")"
    cat > "$tmp_desk" <<DESKEOF
[Desktop Entry]
Type=Application
Name=PassMyWorld
GenericName=Multi-Host Minecraft Server Manager
Comment=Shared Multi-Host Minecraft Server Manager
Exec=$DESKTOP_EXEC
Icon=$ICON_DST_DIR/passmyworld.png
Terminal=true
Categories=Game;
Keywords=Minecraft;Server;PassMyWorld;Hosting;
DESKEOF
    chmod 644 "$tmp_desk"
    rm -f "$APPS_DST_DIR/passmyworld.desktop"
    mv -f "$tmp_desk" "$APPS_DST_DIR/passmyworld.desktop"
    command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -f -t "$XDG_DATA_DIR/icons/hicolor" 2>/dev/null || true
    command -v gtk4-update-icon-cache >/dev/null 2>&1 && gtk4-update-icon-cache -f -t "$XDG_DATA_DIR/icons/hicolor" 2>/dev/null || true
    command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$APPS_DST_DIR" 2>/dev/null || true
fi

if command -v python3 >/dev/null 2>&1 && [[ -f "$REPO_INSTALL/requirements.txt" ]]; then
    if ! python3 -c "import requests, psutil" >/dev/null 2>&1; then
        echo "[UPDATE] Installing Python dependencies..."
        python3 -m pip install --user -r "$REPO_INSTALL/requirements.txt" >/dev/null 2>&1 \
            || python3 -m pip install --user --break-system-packages -r "$REPO_INSTALL/requirements.txt" >/dev/null 2>&1 \
            || true
        if ! python3 -c "import requests, psutil" >/dev/null 2>&1; then
            echo "[FAIL] Missing required Python packages ('requests' and 'psutil') after update." >&2
            echo "Install manually with: python3 -m pip install --user -r $REPO_INSTALL/requirements.txt" >&2
            exit 1
        fi
    fi
fi

if (( NO_RESTART == 0 )); then
    if ! restart_agent; then
        echo "[FAIL] Files updated, but mc-host-agent failed to restart. Check 'mcserver agent start'." >&2
        exit 1
    fi
    restart_extra_profiles || true
    AGENT_STOPPED_FOR_UPDATE=0
    if command -v systemctl >/dev/null 2>&1 && [[ -f "$SYSTEMD_USER_DIR/mc-host-agent.service" ]]; then
        echo "[ OK  ] Restarted systemd user service: mc-host-agent.service"
    else
        echo "[ OK  ] Restarted background mc-host-agent."
    fi
fi

SWAP_PENDING_BACKUP=0
rm -rf "${REPO_INSTALL}.bak" 2>/dev/null || true
if [[ "${COMMIT_FULL_SHA:-}" =~ ^[0-9a-fA-F]{40}$ ]]; then
    printf '%s' "${COMMIT_FULL_SHA,,}" > "$REPO_INSTALL/.pmw_commit" 2>/dev/null || true
fi

echo
if [[ -n "$COMMIT_LABEL" ]]; then
    echo "[ OK  ] passmyworld-cli updated successfully (commit $COMMIT_LABEL)."
else
    echo "[ OK  ] passmyworld-cli updated successfully."
fi
echo "        State, worlds, backups, and server configs were preserved."
echo "        Run 'mcserver status' anytime to verify."
echo
