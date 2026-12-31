#!/usr/bin/env bash
LOCAL_BIN="${MCH_LOCAL_BIN:-$HOME/.local/bin}"
SHARE_BASE="${XDG_DATA_HOME:-$HOME/.local/share}/mc-host-manager"
REPO_INSTALL="$SHARE_BASE/repo"
MC="$LOCAL_BIN/mcserver"

if [[ -x "$MC" ]]; then
    set +e
    out="$("$MC" launch-check 2>/dev/null)"
    rc=$?
    set -e
    if (( rc == 42 )); then
        remote_sha="${out#UPDATE }"
        remote_sha="${remote_sha%%[[:space:]]*}"
        if [[ -f "$REPO_INSTALL/update.sh" ]]; then
            echo
            echo "[UPDATE] A new passmyworld-cli update is available (${remote_sha:0:7})."
            read -r -p "Install update now? [y/N]: " ans || ans=""
            if [[ "$ans" =~ ^[Yy]$ ]]; then
                tmp_upd="$(mktemp "${TMPDIR:-/tmp}/pmw-auto-update-XXXXXX.sh")"
                cp "$REPO_INSTALL/update.sh" "$tmp_upd"
                chmod +x "$tmp_upd"
                echo "[AUTO-UPDATE] Updating passmyworld-cli to latest version..."
                if bash "$tmp_upd"; then
                    if [[ -n "$remote_sha" ]]; then
                        "$MC" launch-check --record "$remote_sha" >/dev/null 2>&1 || true
                    fi
                fi
                rm -f "$tmp_upd" 2>/dev/null || true
            fi
        fi
    fi
    "$MC" status || true
else
    echo "[FAIL] mcserver not found at $MC"
fi
echo
exec bash
