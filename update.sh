#!/usr/bin/env bash
set -euo pipefail

# Self-updater for passmyworld-cli on Linux (works in a git clone OR ZIP install without re-running setup.sh).
# Preserves cluster_config.json, profiles, tokens, worlds, backups, Java, and Playit.

BRANCH="${MCH_UPDATE_BRANCH:-main}"
GITHUB_REPO="${MCH_GITHUB_REPO:-shivam238/passmyworld-cli}"
SOURCE_OVERRIDE=""
NO_RESTART=0

while (( $# > 0 )); do
    case "$1" in
        --branch) BRANCH="$2"; shift 2 ;;
        --source) SOURCE_OVERRIDE="$2"; shift 2 ;;
        --no-restart) NO_RESTART=1; shift ;;
        -h|--help)
            echo "Usage: bash update.sh [--branch main] [--source <dir-or-tarball>] [--no-restart]"
            exit 0
            ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SHARE_BASE="${XDG_DATA_HOME:-$HOME/.local/share}/mc-host-manager"
STATE_BASE="${XDG_STATE_HOME:-$HOME/.local/state}/mc-host-manager"
LOCAL_BIN="${MCH_LOCAL_BIN:-$HOME/.local/bin}"
SYSTEMD_USER_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
REPO_INSTALL="$SHARE_BASE/repo"

echo
echo "=========================================================="
echo "  passmyworld-cli — Linux Updater"
echo "=========================================================="

# 1. Safety guard: refuse update while Minecraft is running locally
check_ports_and_java() {
    if pgrep -f 'fabric-server-launch\.jar|cardboard-server' >/dev/null 2>&1; then
        return 1
    fi
    local ports="25565"
    if command -v python3 >/dev/null 2>&1 && [[ -d "$STATE_BASE" ]]; then
        ports=$(python3 - "$STATE_BASE" <<'PY' 2>/dev/null || echo "25565"
import json, sys
from pathlib import Path
base = Path(sys.argv[1])
found = {"25565"}
for p in [base / "cluster_config.json", *base.glob("profiles/*/cluster_config.json")]:
    if p.is_file():
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            if d.get("mc_port"):
                found.add(str(int(d["mc_port"])))
        except Exception:
            pass
print(" ".join(sorted(found)))
PY
)
    fi
    if command -v ss >/dev/null 2>&1; then
        local pt
        for pt in $ports; do
            if ss -tuln 2>/dev/null | grep -qE "[:.]$pt[[:space:]]"; then
                return 1
            fi
        done
    fi
    return 0
}

if ! check_ports_and_java; then
    echo "[FAIL] Minecraft server is currently RUNNING on this PC." >&2
    echo "Run 'mcserver off' first so your world saves & syncs before updating." >&2
    exit 1
fi

# 2. Fetch or locate latest source into verified staging directory
TMP_STAGE="$(mktemp -d /tmp/mch-update-XXXXXX)"
cleanup() {
    rm -rf "$TMP_STAGE"
}
trap cleanup EXIT

STAGED_SRC=""
COMMIT_LABEL=""

if [[ -n "$SOURCE_OVERRIDE" ]]; then
    if [[ -d "$SOURCE_OVERRIDE" ]]; then
        echo "[UPDATE] Using local source directory: $SOURCE_OVERRIDE"
        STAGED_SRC="$TMP_STAGE/src"
        mkdir -p "$STAGED_SRC"
        cp -a "$SOURCE_OVERRIDE/." "$STAGED_SRC/"
    elif [[ -f "$SOURCE_OVERRIDE" ]]; then
        echo "[UPDATE] Extracting archive: $SOURCE_OVERRIDE"
        mkdir -p "$TMP_STAGE/ext"
        tar -xzf "$SOURCE_OVERRIDE" -C "$TMP_STAGE/ext"
        if [[ -f "$TMP_STAGE/ext/mc_cli.py" ]]; then
            STAGED_SRC="$TMP_STAGE/ext"
        else
            STAGED_SRC="$(find "$TMP_STAGE/ext" -mindepth 1 -maxdepth 2 -name mc_cli.py -exec dirname {} \; | head -n 1)"
        fi
    else
        echo "[FAIL] Source path not found: $SOURCE_OVERRIDE" >&2
        exit 1
    fi
elif [[ -d "$SCRIPT_DIR/.git" ]] && command -v git >/dev/null 2>&1; then
    echo "[UPDATE] Pulling latest '$BRANCH' in $SCRIPT_DIR..."
    if git -C "$SCRIPT_DIR" pull --ff-only origin "$BRANCH"; then
        COMMIT_LABEL="$(git -C "$SCRIPT_DIR" rev-parse --short HEAD 2>/dev/null || true)"
        STAGED_SRC="$SCRIPT_DIR"
    else
        echo "[WARN ] git pull --ff-only failed in $SCRIPT_DIR; downloading fresh archive from GitHub..."
    fi
fi

if [[ -z "$STAGED_SRC" ]]; then
    TAR_URL="https://github.com/${GITHUB_REPO}/archive/refs/heads/${BRANCH}.tar.gz"
    echo "[UPDATE] Downloading latest '$BRANCH' from GitHub..."
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$TAR_URL" -o "$TMP_STAGE/main.tar.gz"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$TMP_STAGE/main.tar.gz" "$TAR_URL"
    else
        echo "[FAIL] Need curl, wget, or git to fetch updates from GitHub." >&2
        exit 1
    fi
    mkdir -p "$TMP_STAGE/ext"
    tar -xzf "$TMP_STAGE/main.tar.gz" -C "$TMP_STAGE/ext"
    STAGED_SRC="$(find "$TMP_STAGE/ext" -mindepth 1 -maxdepth 2 -name mc_cli.py -exec dirname {} \; | head -n 1)"
fi

if [[ -z "$STAGED_SRC" || ! -f "$STAGED_SRC/mc_cli.py" || ! -f "$STAGED_SRC/mc_agent.py" || ! -f "$STAGED_SRC/utils/cluster_state.py" ]]; then
    echo "[FAIL] Update verification failed: staged files missing mc_cli.py / mc_agent.py / utils/." >&2
    exit 1
fi

# 3. Stop running agent cleanly before swapping installed files
if (( NO_RESTART == 0 )); then
    if command -v systemctl >/dev/null 2>&1 && systemctl --user list-unit-files mc-host-agent.service >/dev/null 2>&1; then
        systemctl --user stop mc-host-agent.service 2>/dev/null || true
    fi
    pkill -f "mc_agent\.py" 2>/dev/null || true
fi

# 4. Update installed repo directory (preserving any local .git metadata if present)
mkdir -p "$SHARE_BASE" "$LOCAL_BIN"

SAME_DIR=0
if [[ -d "$REPO_INSTALL" ]] && [[ "$(cd "$STAGED_SRC" && pwd)" == "$(cd "$REPO_INSTALL" && pwd)" ]]; then
    SAME_DIR=1
fi

if (( SAME_DIR == 0 )); then
    if [[ -d "$REPO_INSTALL/.git" ]] && command -v git >/dev/null 2>&1 && [[ -z "$SOURCE_OVERRIDE" ]]; then
        echo "[UPDATE] Fast-forwarding installed repo: $REPO_INSTALL"
        if git -C "$REPO_INSTALL" pull --ff-only origin "$BRANCH" 2>/dev/null; then
            [[ -z "$COMMIT_LABEL" ]] && COMMIT_LABEL="$(git -C "$REPO_INSTALL" rev-parse --short HEAD 2>/dev/null || true)"
        else
            echo "[WARN ] Installed repo git pull skipped; refreshing code files from staged snapshot..."
            for sub in utils windows linux cloudflare_worker tests; do
                rm -rf "$REPO_INSTALL/$sub"
            done
            cp -a "$STAGED_SRC/." "$REPO_INSTALL/"
        fi
    else
        echo "[UPDATE] Installing updated files into: $REPO_INSTALL"
        rm -rf "$REPO_INSTALL"
        mkdir -p "$REPO_INSTALL"
        cp -a "$STAGED_SRC/." "$REPO_INSTALL/"
        rm -rf "$REPO_INSTALL/.git" 2>/dev/null || true
    fi
fi

install -m 755 "$REPO_INSTALL/linux/mcserver" "$LOCAL_BIN/mcserver"
chmod +x "$REPO_INSTALL/update.sh" "$REPO_INSTALL/setup.sh" "$REPO_INSTALL/uninstall.sh" 2>/dev/null || true
echo "[ OK  ] Updated CLI wrapper: $LOCAL_BIN/mcserver"

# Ensure required Python packages exist if a new dependency was added
if command -v python3 >/dev/null 2>&1 && [[ -f "$REPO_INSTALL/requirements.txt" ]]; then
    if ! python3 -c "import requests, psutil" >/dev/null 2>&1; then
        python3 -m pip install --user -r "$REPO_INSTALL/requirements.txt" >/dev/null 2>&1 \
            || python3 -m pip install --user --break-system-packages -r "$REPO_INSTALL/requirements.txt" >/dev/null 2>&1 \
            || true
    fi
fi

# 5. Restart agent cleanly
if (( NO_RESTART == 0 )); then
    if command -v systemctl >/dev/null 2>&1 && [[ -f "$SYSTEMD_USER_DIR/mc-host-agent.service" ]]; then
        systemctl --user daemon-reload 2>/dev/null || true
        systemctl --user restart mc-host-agent.service
        echo "[ OK  ] Restarted systemd user service: mc-host-agent.service"
    else
        python3 "$REPO_INSTALL/mc_cli.py" agent start || true
    fi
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
