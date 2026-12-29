#!/usr/bin/env bash
set -euo pipefail

SHARE_BASE="${XDG_DATA_HOME:-$HOME/.local/share}/mc-host-manager"
STATE_BASE="${XDG_STATE_HOME:-$HOME/.local/state}/mc-host-manager"
LOCAL_BIN="$HOME/.local/bin"
SYSTEMD_USER_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
CFG_PATH="$STATE_BASE/cluster_config.json"
SMP_ROOT="$HOME/Games/minecraft/my_mc_server"

if [[ -f "$CFG_PATH" ]] && command -v python3 >/dev/null 2>&1; then
    detected=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("smp_root",""))' "$CFG_PATH" 2>/dev/null || true)
    [[ -n "$detected" ]] && SMP_ROOT="$detected"
fi

echo
echo "================================================================"
echo "  mcjehm-cli - Complete Linux Uninstall & Cleanup"
echo "================================================================"
echo "This will remove:"
echo "  - mc-host-agent.service & running mc_agent.py"
echo "  - $LOCAL_BIN/mcserver & $LOCAL_BIN/mcjehm-cli"
echo "  - $SHARE_BASE and $STATE_BASE (config, tokens, portable Java)"
echo
read -r -p "Type YES to uninstall mcjehm-cli: " confirm
if [[ "$confirm" != "YES" ]]; then
    echo "Cancelled."
    exit 0
fi

# Safety check: refuse if Minecraft server is running locally
if ss -tuln 2>/dev/null | grep -qE '[:.]25565[[:space:]]' || pgrep -f 'fabric-server-launch\.jar' >/dev/null 2>&1; then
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
rm -f "$LOCAL_BIN/mcserver" "$LOCAL_BIN/mcjehm-cli"
rm -rf "$SHARE_BASE" "$STATE_BASE"

echo "[3/4] Cleaning temp files..."
rm -rf /tmp/mch-* /tmp/mc-host-manager* 2>/dev/null || true

echo "[4/4] Local SMP world/backups check: $SMP_ROOT"
if [[ -d "$SMP_ROOT" ]]; then
    read -r -p "Delete local Minecraft world & backups folder too? Type DELETE-WORLD (or Enter to keep): " del_world || true
    if [[ "$del_world" == "DELETE-WORLD" ]]; then
        rm -rf "$SMP_ROOT"
        echo "[ OK  ] Deleted local SMP folder: $SMP_ROOT"
    else
        echo "[ OK  ] Kept local SMP folder: $SMP_ROOT"
    fi
fi

echo
echo "[ OK  ] mcjehm-cli Linux uninstall complete."
