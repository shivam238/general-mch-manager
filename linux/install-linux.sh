#!/usr/bin/env bash
set -euo pipefail

# Portable Linux Installer for passmyworld-cli (Multi-Host Minecraft Manager)
# Works on Fedora, Ubuntu, Debian, Arch, Pop!_OS, etc.

SMP_ROOT="${SMP_ROOT:-$HOME/Games/minecraft/my_mc_server}"
NODE_NAME="${NODE_NAME:-$(hostname -s 2>/dev/null || hostname)}"
DEFAULT_HOST_ID=$(printf '%s' "$NODE_NAME" | tr '[:upper:]' '[:lower:]' | tr -cs 'a-z0-9-' '-' | sed 's/^-//;s/-$//')
DEFAULT_HOST_SUFFIX=$(python3 -c 'import secrets; print(secrets.token_hex(2))' 2>/dev/null || awk 'BEGIN{srand(); printf "%04x", int(rand()*65536)}')
NODE_ID="${NODE_ID:-${DEFAULT_HOST_ID}-linux-${DEFAULT_HOST_SUFFIX}}"
PAIR_TOKEN="${PAIR_TOKEN:-}"
AGENT_PORT="${AGENT_PORT:-7842}"
NON_INTERACTIVE=0
SKIP_TAILSCALE=0
SKIP_PLAYIT=0
SKIP_FIREWALL=0
SKIP_WIZARD=0
SKIP_JAVA="${MC_SKIP_JAVA_INSTALL:-0}"

while (( $# > 0 )); do
    case "$1" in
        --smp-root) SMP_ROOT="$2"; shift 2 ;;
        --node-name) NODE_NAME="$2"; shift 2 ;;
        --node-id) NODE_ID="$2"; shift 2 ;;
        --pair-token) PAIR_TOKEN="$2"; shift 2 ;;
        --port) AGENT_PORT="$2"; shift 2 ;;
        --non-interactive) NON_INTERACTIVE=1; shift ;;
        --skip-tailscale) SKIP_TAILSCALE=1; shift ;;
        --skip-playit) SKIP_PLAYIT=1; shift ;;
        --skip-firewall) SKIP_FIREWALL=1; shift ;;
        --skip-wizard) SKIP_WIZARD=1; shift ;;
        --skip-java) SKIP_JAVA=1; shift ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
if [[ ! -f "$REPO_ROOT/mc_cli.py" ]]; then
    echo "[FAIL] mc_cli.py not found in '$REPO_ROOT'. Extract the full archive first." >&2
    exit 1
fi

SHARE_BASE="${XDG_DATA_HOME:-$HOME/.local/share}/mc-host-manager"
STATE_BASE="${XDG_STATE_HOME:-$HOME/.local/state}/mc-host-manager"
LOCAL_BIN="${MCH_LOCAL_BIN:-$HOME/.local/bin}"
SYSTEMD_USER_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
REPO_INSTALL="$SHARE_BASE/repo"
PORTABLE_JAVA_DIR="$SHARE_BASE/java"

mkdir -p "$SHARE_BASE" "$STATE_BASE" "$LOCAL_BIN" "$SYSTEMD_USER_DIR"

echo
echo "=========================================================="
echo "  passmyworld-cli — Multi-Host Minecraft Manager (Linux Setup)"
echo "=========================================================="
echo "  Host Name:    $NODE_NAME ($NODE_ID)"
echo "  Arch:         $(uname -m)"
echo

# 1. Python 3.10+ & requests
echo "[SETUP] Checking Python 3.10+ & requests..."
if ! command -v python3 >/dev/null 2>&1 || ! python3 -c "import sys; assert sys.version_info >= (3, 10)" >/dev/null 2>&1; then
    if command -v dnf >/dev/null 2>&1; then
        sudo dnf install -y python3 python3-pip python3-requests || true
    elif command -v yum >/dev/null 2>&1; then
        sudo yum install -y python3 python3-pip python3-requests || true
    elif command -v apt-get >/dev/null 2>&1; then
        sudo apt-get update && sudo apt-get install -y python3 python3-pip python3-requests || true
    elif command -v pacman >/dev/null 2>&1; then
        sudo pacman -Sy --noconfirm python python-pip python-requests || true
    elif command -v zypper >/dev/null 2>&1; then
        sudo zypper --non-interactive install python3 python3-pip python3-requests || true
    elif command -v apk >/dev/null 2>&1; then
        sudo apk add python3 py3-pip py3-requests || true
    fi
fi
python3 -c "import sys; assert sys.version_info >= (3, 10)" >/dev/null 2>&1 || {
    echo "[FAIL] Python 3.10+ is required." >&2
    exit 1
}

if ! python3 -c "import requests" >/dev/null 2>&1; then
    python3 -m pip install --user -r "$REPO_ROOT/requirements.txt" >/dev/null 2>&1 \
        || python3 -m pip install --user --break-system-packages -r "$REPO_ROOT/requirements.txt" >/dev/null 2>&1 \
        || python3 -m pip install --user requests >/dev/null 2>&1 \
        || python3 -m pip install --user --break-system-packages requests >/dev/null 2>&1 \
        || {
            if command -v dnf >/dev/null 2>&1; then sudo dnf install -y python3-requests python3-psutil || true; fi
            if command -v yum >/dev/null 2>&1; then sudo yum install -y python3-requests python3-psutil || true; fi
            if command -v apt-get >/dev/null 2>&1; then sudo apt-get install -y python3-requests python3-psutil || true; fi
            if command -v pacman >/dev/null 2>&1; then sudo pacman -Sy --noconfirm python-requests python-psutil || true; fi
            if command -v zypper >/dev/null 2>&1; then sudo zypper --non-interactive install python3-requests python3-psutil || true; fi
            if command -v apk >/dev/null 2>&1; then sudo apk add py3-requests py3-psutil || true; fi
        }
fi
if ! python3 -c "import psutil" >/dev/null 2>&1; then
    python3 -m pip install --user psutil >/dev/null 2>&1 \
        || python3 -m pip install --user --break-system-packages psutil >/dev/null 2>&1 \
        || true
fi
python3 -c "import requests" >/dev/null 2>&1 || {
    echo "[FAIL] Python 'requests' package could not be installed." >&2
    exit 1
}
echo "[ OK  ] Python & dependencies verified."

# 2. Java 25+ check / portable Temurin 25 install
echo "[SETUP] Checking Java 25+..."
get_java_major() {
    local jbin="$1"
    "$jbin" -version 2>&1 | sed -n 's/.*version "\([0-9][0-9]*\).*/\1/p' | head -n 1
}

JAVA_BIN=""
if [[ -x "$PORTABLE_JAVA_DIR/bin/java" ]]; then
    maj=$(get_java_major "$PORTABLE_JAVA_DIR/bin/java" || true)
    if [[ -n "$maj" ]] && (( maj >= 25 )); then JAVA_BIN="$PORTABLE_JAVA_DIR/bin/java"; fi
fi
if [[ -z "$JAVA_BIN" ]] && command -v java >/dev/null 2>&1; then
    maj=$(get_java_major "$(command -v java)" || true)
    if [[ -n "$maj" ]] && (( maj >= 25 )); then JAVA_BIN="$(command -v java)"; fi
fi

if [[ -z "$JAVA_BIN" && "$SKIP_JAVA" == "0" ]]; then
    echo "[WARN ] Java 25+ not found. Trying automatic install..."
    arch="$(uname -m)"
    api_arch="x64"
    [[ "$arch" == "aarch64" || "$arch" == "arm64" ]] && api_arch="aarch64"
    if command -v curl >/dev/null 2>&1 && command -v tar >/dev/null 2>&1; then
        tmp_jdk_dir="$(mktemp -d "${TMPDIR:-/tmp}/mch-temurin25-XXXXXX")"
        tmp_tar="$tmp_jdk_dir/temurin25.tar.gz"
        tmp_ext="$tmp_jdk_dir/extract"
        mkdir -p "$tmp_ext"
        if curl -fsSL "https://api.adoptium.net/v3/binary/latest/25/ga/linux/${api_arch}/jdk/hotspot/normal/eclipse" -o "$tmp_tar" && tar -xzf "$tmp_tar" -C "$tmp_ext"; then
            top_dir=$(find "$tmp_ext" -mindepth 1 -maxdepth 1 -type d | head -n 1)
            if [[ -n "$top_dir" && -x "$top_dir/bin/java" ]]; then
                rm -rf "$PORTABLE_JAVA_DIR"
                mv "$top_dir" "$PORTABLE_JAVA_DIR"
                JAVA_BIN="$PORTABLE_JAVA_DIR/bin/java"
            fi
        fi
        rm -rf "$tmp_jdk_dir"
    fi
fi

if [[ -n "$JAVA_BIN" ]]; then
    echo "[ OK  ] Java $(get_java_major "$JAVA_BIN") verified ($JAVA_BIN)."
else
    echo "[WARN ] Java 25+ could not be installed automatically. Install Temurin JDK 25 from https://adoptium.net/."
    JAVA_BIN="java"
fi

# 3. Tailscale auto-check / install / status
echo "[SETUP] Checking Tailscale & Playit.gg..."
if ! command -v tailscale >/dev/null 2>&1 && (( SKIP_TAILSCALE == 0 )); then
    echo "[WARN ] Tailscale not found. Installing via official Tailscale script..."
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL https://tailscale.com/install.sh | sh || true
    fi
fi

if command -v tailscale >/dev/null 2>&1; then
    if command -v systemctl >/dev/null 2>&1; then
        systemctl is-active --quiet tailscaled 2>/dev/null || sudo systemctl enable --now tailscaled 2>/dev/null || true
    fi
    TS_IP=$(tailscale ip -4 2>/dev/null | head -n 1 || true)
    if [[ -n "$TS_IP" ]]; then
        echo "[ OK  ] Tailscale connected ($TS_IP)."
    else
        echo "[WARN ] Tailscale installed but not logged in yet."
        if (( SKIP_TAILSCALE == 0 )); then
            if (( NON_INTERACTIVE == 0 )); then
                sudo tailscale up || true
            else
                ts_out=$(timeout 6s sudo tailscale up 2>&1 || true)
                ts_url=$(printf '%s\n' "$ts_out" | grep -Eo 'https://login\.tailscale\.com/[^[:space:]]+' | head -n 1 || true)
                if [[ -n "$ts_url" ]]; then
                    echo "[WARN ] TAILSCALE_LOGIN_REQUIRED: Open $ts_url in browser to connect & accept tailnet share."
                else
                    echo "[WARN ] Run 'sudo tailscale up' once to sign in and connect."
                fi
            fi
        fi
    fi
else
    echo "[WARN ] Tailscale not found. Install from https://tailscale.com/download/linux for live peer handover & Voice Chat."
fi

if ! command -v playit >/dev/null 2>&1 && [[ ! -x "$LOCAL_BIN/playit" ]] && (( SKIP_PLAYIT == 0 )); then
    if command -v curl >/dev/null 2>&1; then
        echo "[SETUP] Downloading official Playit.gg CLI to '$LOCAL_BIN/playit'..."
        p_arch="amd64"
        [[ "$(uname -m)" == "aarch64" || "$(uname -m)" == "arm64" ]] && p_arch="aarch64"
        if curl -fsSL "https://github.com/playit-cloud/playit-agent/releases/latest/download/playit-linux-${p_arch}" -o "$LOCAL_BIN/playit.tmp"; then
            chmod +x "$LOCAL_BIN/playit.tmp"
            mv "$LOCAL_BIN/playit.tmp" "$LOCAL_BIN/playit"
            echo "[ OK  ] Installed Playit.gg CLI to '$LOCAL_BIN/playit'."
        else
            rm -f "$LOCAL_BIN/playit.tmp"
            echo "[WARN ] Could not auto-download Playit.gg."
        fi
    fi
fi

if command -v playit >/dev/null 2>&1 || [[ -x "$LOCAL_BIN/playit" ]]; then
    echo "[ OK  ] Playit.gg binary ready."
else
    echo "[WARN ] Playit.gg ('playit') not found yet. Install it if using 'mcserver on crossplay playit'."
fi

# 4. Prepare default directory layout (Wizard will customize paths & JAR)
echo "[SETUP] Preparing default workspace at '$SMP_ROOT'..."
SERVER_DIR="$SMP_ROOT/server"
BACKUPS_DIR="$SMP_ROOT/backups"
mkdir -p "$SERVER_DIR" "$BACKUPS_DIR"

# 5. Copy portable repo atomically & install mcserver wrapper
echo "[SETUP] Installing portable mcserver CLI to '$LOCAL_BIN/mcserver'..."
if command -v systemctl >/dev/null 2>&1 && [[ -f "$SYSTEMD_USER_DIR/mc-host-agent.service" ]]; then
    systemctl --user stop mc-host-agent.service >/dev/null 2>&1 || true
fi
pkill -f "$REPO_INSTALL/mc_agent\.py" 2>/dev/null || true
RESOLVED_REPO_ROOT="$(realpath -m "$REPO_ROOT" 2>/dev/null || readlink -f "$REPO_ROOT" 2>/dev/null || printf '%s' "$REPO_ROOT")"
RESOLVED_REPO_INSTALL="$(realpath -m "$REPO_INSTALL" 2>/dev/null || readlink -f "$REPO_INSTALL" 2>/dev/null || printf '%s' "$REPO_INSTALL")"
if [[ -n "$RESOLVED_REPO_INSTALL" && "$RESOLVED_REPO_INSTALL" != "$REPO_INSTALL" ]]; then
    pkill -f "$RESOLVED_REPO_INSTALL/mc_agent\.py" 2>/dev/null || true
fi
for _wait_ag in 1 2 3 4 5 6 7 8 9 10; do
    pgrep -f "$REPO_INSTALL/mc_agent\.py" >/dev/null 2>&1 || break
    sleep 0.2
done
if [[ "$RESOLVED_REPO_ROOT" == "$RESOLVED_REPO_INSTALL" || "$REPO_ROOT" == "$REPO_INSTALL" ]]; then
    echo "[INFO ] Running installer from existing installed location ($REPO_INSTALL); preserving repo files."
else
    REPO_NEW="${REPO_INSTALL}.new"
    REPO_BAK="${REPO_INSTALL}.bak"
    rm -rf "$REPO_NEW" "$REPO_BAK"
    mkdir -p "$REPO_NEW"
    cp -a "$REPO_ROOT/." "$REPO_NEW/"
    if [[ ! -f "$REPO_NEW/mc_cli.py" || ! -f "$REPO_NEW/mc_agent.py" || ! -f "$REPO_NEW/utils/cluster_state.py" ]]; then
        rm -rf "$REPO_NEW"
        echo "[FAIL] Staged copy verification failed; existing install untouched." >&2
        exit 1
    fi
    if [[ -d "$REPO_INSTALL" ]]; then
        mv "$REPO_INSTALL" "$REPO_BAK"
    fi
    if ! mv "$REPO_NEW" "$REPO_INSTALL"; then
        [[ -d "$REPO_BAK" && ! -e "$REPO_INSTALL" ]] && mv "$REPO_BAK" "$REPO_INSTALL" || true
        rm -rf "$REPO_NEW" 2>/dev/null || true
        echo "[FAIL] Atomic repo install failed; restored previous install." >&2
        exit 1
    fi
    rm -rf "$REPO_BAK" 2>/dev/null || true
fi
install -m 755 "$REPO_INSTALL/linux/mcserver" "$LOCAL_BIN/mcserver"
if [[ -f "$REPO_INSTALL/linux/passmyworld-launch.sh" ]]; then
    install -m 755 "$REPO_INSTALL/linux/passmyworld-launch.sh" "$LOCAL_BIN/passmyworld-launch"
fi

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
    mv -f "$tmp_desk" "$APPS_DST_DIR/passmyworld.desktop"
    command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -f -t "$XDG_DATA_DIR/icons/hicolor" 2>/dev/null || true
    command -v gtk4-update-icon-cache >/dev/null 2>&1 && gtk4-update-icon-cache -f -t "$XDG_DATA_DIR/icons/hicolor" 2>/dev/null || true
    command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$APPS_DST_DIR" 2>/dev/null || true
fi

if [[ ":$PATH:" != *":$LOCAL_BIN:"* ]]; then
    for rc in "$HOME/.bashrc" "$HOME/.profile" "$HOME/.zshrc"; do
        if [[ -f "$rc" ]] && ! grep -q '\.local/bin' "$rc"; then
            printf '\nexport PATH="$HOME/.local/bin:$PATH"\n' >> "$rc"
        fi
    done
    export PATH="$LOCAL_BIN:$PATH"
    echo "[ OK  ] Added '$LOCAL_BIN' to shell PATH."
fi

# 6. Write initial portable cluster_config.json if absent
CFG_PATH="$STATE_BASE/cluster_config.json"
if [[ ! -f "$CFG_PATH" ]]; then
    python3 - "$NODE_ID" "$NODE_NAME" "$SMP_ROOT" "$SERVER_DIR" "$BACKUPS_DIR" "$AGENT_PORT" "$JAVA_BIN" "$CFG_PATH" <<'PY'
import json, sys
from pathlib import Path
node_id, node_name, smp_root, server_dir, backups_dir, agent_port, java_bin, cfg_path = sys.argv[1:9]
cfg = {
    "enabled": False,
    "cluster_id": "my-smp",
    "node_id": node_id,
    "node_name": node_name,
    "smp_root": smp_root,
    "server_dir": server_dir,
    "backups_dir": backups_dir,
    "server_jar": "server.jar",
    "tmux_session": "",
    "mc_port": 25565,
    "voicechat_port": 24454,
    "agent_port": int(agent_port),
    "java_bin": java_bin,
    "min_ram": "2G",
    "max_ram": "4G",
    "backup_retention": 10,
    "allow_console": False,
    "portable_cli": True,
    "peers": {},
    "providers": {},
}
Path(cfg_path).write_text(json.dumps(cfg, indent=2), encoding="utf-8")
PY
    echo "[ OK  ] Initialized portable cluster_config.json."
fi

# 7. Firewall hints / rules
if (( SKIP_FIREWALL == 0 )); then
    if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
        echo "[INFO ] firewalld detected. To allow Minecraft + VoiceChat + Agent ports, run:"
        echo "  sudo firewall-cmd --add-port=25565/tcp --add-port=24454/udp --add-port=$AGENT_PORT/tcp --permanent && sudo firewall-cmd --reload"
    elif command -v ufw >/dev/null 2>&1 && grep -qi "Status: active" <<<"$(sudo -n ufw status 2>/dev/null || true)"; then
        echo "[INFO ] ufw active. Allow ports with: sudo ufw allow 25565/tcp && sudo ufw allow 24454/udp && sudo ufw allow $AGENT_PORT/tcp"
    fi
fi

# 8. Install & start systemd --user service (with fallback)
PY_BIN_SD="$(command -v python3)"
REPO_WD_ESC="${REPO_INSTALL//\\/\\\\}"
REPO_WD_ESC="${REPO_WD_ESC//%/%%}"
REPO_SD_ESC="${REPO_INSTALL//\\/\\\\}"
REPO_SD_ESC="${REPO_SD_ESC//\"/\\\"}"
REPO_SD_ESC="${REPO_SD_ESC//%/%%}"
REPO_SD_ESC="${REPO_SD_ESC//$/\$\$}"
PY_SD_ESC="${PY_BIN_SD//\\/\\\\}"
PY_SD_ESC="${PY_SD_ESC//\"/\\\"}"
PY_SD_ESC="${PY_SD_ESC//%/%%}"
PY_SD_ESC="${PY_SD_ESC//$/\$\$}"
cat > "$SYSTEMD_USER_DIR/mc-host-agent.service" <<EOF
[Unit]
Description=passmyworld-cli Multi-Host Minecraft Peer & Sync Agent
After=network-online.target

[Service]
Type=simple
WorkingDirectory=$REPO_WD_ESC
Environment="PYTHONPATH=$REPO_SD_ESC"
ExecStart="$PY_SD_ESC" "$REPO_SD_ESC/mc_agent.py"
Restart=on-failure
RestartSec=3
TimeoutStopSec=150

[Install]
WantedBy=default.target
EOF

if command -v systemctl >/dev/null 2>&1 && systemctl --user daemon-reload >/dev/null 2>&1; then
    systemctl --user enable --now mc-host-agent.service >/dev/null 2>&1 || true
fi
"$LOCAL_BIN/mcserver" agent start || true
if (( NON_INTERACTIVE == 0 )) && [[ -x "$LOCAL_BIN/mcserver" ]]; then
    "$LOCAL_BIN/mcserver" launch-check --record-current >/dev/null 2>&1 || true
fi

# 9. Pairing or Interactive Setup Wizard
if [[ -n "$PAIR_TOKEN" ]]; then
    echo "[SETUP] Joining cluster..."
    "$LOCAL_BIN/mcserver" pair-join "$PAIR_TOKEN" --my-id "$NODE_ID" --my-name "$NODE_NAME" --smp-root "$SMP_ROOT" --port "$AGENT_PORT"
elif (( NON_INTERACTIVE == 0 && SKIP_WIZARD == 0 )); then
    if [[ -t 0 ]]; then
        "$LOCAL_BIN/mcserver" wizard
    elif { : </dev/tty; } 2>/dev/null; then
        "$LOCAL_BIN/mcserver" wizard </dev/tty
    else
        echo "[INFO ] No interactive terminal detected; running setup with non-interactive defaults..."
        "$LOCAL_BIN/mcserver" wizard --non-interactive
    fi
fi

echo
echo "=========================================================="
echo "  Linux Setup Complete! Open terminal and run:"
echo "    mcserver status"
echo "    mcserver wizard     (re-run setup wizard anytime)"
echo "    mcserver on crossplay"
echo "=========================================================="
