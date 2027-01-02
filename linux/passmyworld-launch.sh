#!/usr/bin/env bash
LOCAL_BIN="${MCH_LOCAL_BIN:-$HOME/.local/bin}"
SHARE_BASE="${XDG_DATA_HOME:-$HOME/.local/share}/mc-host-manager"
REPO_INSTALL="$SHARE_BASE/repo"
MC="$LOCAL_BIN/mcserver"

_pmw_get_title() {
    local ver=""
    if [[ -f "$REPO_INSTALL/pyproject.toml" ]]; then
        ver="$(sed -n 's/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([0-9A-Za-z._+-]*\)".*/\1/p' "$REPO_INSTALL/pyproject.toml" | head -n 1)"
    fi
    if [[ -n "$ver" ]]; then
        printf 'PassMyWorld v%s' "$ver"
    else
        printf 'PassMyWorld'
    fi
}

PMW_TITLE="$(_pmw_get_title)"
printf '\033]0;%s\007' "$PMW_TITLE" 2>/dev/null || true

if [[ -x "$MC" ]]; then
    [[ -t 1 ]] && printf '\r\033[K\033[2m%s: checking for updates...\033[0m' "$PMW_TITLE"
    set +e
    if command -v timeout >/dev/null 2>&1; then
        out="$(timeout 3 "$MC" launch-check 2>/dev/null)"
    else
        out="$("$MC" launch-check 2>/dev/null)"
    fi
    rc=$?
    set -e
    [[ -t 1 ]] && printf '\r\033[K'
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
                    PMW_TITLE="$(_pmw_get_title)"
                    printf '\033]0;%s\007' "$PMW_TITLE" 2>/dev/null || true
                fi
                rm -f "$tmp_upd" 2>/dev/null || true
            fi
        fi
    fi
    set +e
    "$MC" menu
    menu_rc=$?
    set -e
    if (( menu_rc != 20 )); then
        exit "$menu_rc"
    fi
else
    echo "[FAIL] mcserver not found at $MC"
fi
echo
tmp_rc="$(mktemp "${TMPDIR:-/tmp}/pmw-bashrc-XXXXXX" 2>/dev/null || true)"
if [[ -n "$tmp_rc" ]]; then
    cat > "$tmp_rc" <<'PMWEOF'
rm -f "${PMW_TMP_RC:-}" 2>/dev/null || true
[[ -f /etc/bashrc ]] && source /etc/bashrc
[[ -f "$HOME/.bashrc" ]] && source "$HOME/.bashrc"
_pmw_title() { printf '\033]0;%s\007' "${PMW_TITLE:-PassMyWorld}"; }
if [[ "$(declare -p PROMPT_COMMAND 2>/dev/null)" == "declare -a"* ]]; then
    PROMPT_COMMAND+=(_pmw_title)
else
    PROMPT_COMMAND="${PROMPT_COMMAND:+$PROMPT_COMMAND; }_pmw_title"
fi
PMWEOF
    exec env PMW_TMP_RC="$tmp_rc" PMW_TITLE="$PMW_TITLE" bash --rcfile "$tmp_rc" -i
fi
exec bash
