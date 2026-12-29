"""Cross-platform ANSI boxed TUI & live progress renderer (Linux & Windows)."""
from __future__ import annotations

import os
import re
import shutil
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

# ANSI style codes
RESET = "\x1b[0m"
BOLD = "\x1b[1m"
DIM = "\x1b[2m"
RED = "\x1b[31m"
GREEN = "\x1b[32m"
YELLOW = "\x1b[33m"
CYAN = "\x1b[36m"
WHITE = "\x1b[97m"

_WINDOWS_VT_READY = False


def enable_terminal_vt() -> None:
    """Enable ANSI VT100 escape sequences and UTF-8 output cleanly on Windows consoles."""
    global _WINDOWS_VT_READY
    if _WINDOWS_VT_READY or os.name != "nt":
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        for handle_id in (-11, -12):  # STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
            h = kernel32.GetStdHandle(handle_id)
            if h and h != -1:
                mode = ctypes.c_uint32()
                if kernel32.GetConsoleMode(h, ctypes.byref(mode)):
                    kernel32.SetConsoleMode(h, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:
        pass
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    _WINDOWS_VT_READY = True


def _supports_unicode() -> bool:
    enc = (getattr(sys.stdout, "encoding", None) or "utf-8").lower()
    return "utf" in enc


def ui_is_live(min_cols: int = 58, min_rows: int = 8) -> bool:
    """True only when stdout & stdin are interactive terminals and plain UI is not forced."""
    if os.environ.get("MCSERVER_PLAIN_UI", "0") == "1":
        return False
    if os.environ.get("TERM", "").lower() == "dumb":
        return False
    if not (sys.stdout.isatty() and sys.stdin.isatty()):
        return False
    enable_terminal_vt()
    try:
        sz = shutil.get_terminal_size((80, 24))
        return sz.columns >= min_cols and sz.lines >= min_rows
    except Exception:
        return True


def _visible_len(text: str) -> int:
    return len(_ANSI_RE.sub("", text))


def _box_chars() -> dict[str, str]:
    if _supports_unicode():
        return {
            "tl": "┌", "tr": "┐", "bl": "└", "br": "┘",
            "ml": "├", "mr": "┤", "h": "─", "v": "│",
            "ok": "✓", "fail": "✗", "skip": "○", "warn": "!",
            "dot": "●", "ptr": "❯",
        }
    return {
        "tl": "+", "tr": "+", "bl": "+", "br": "+",
        "ml": "+", "mr": "+", "h": "-", "v": "|",
        "ok": "OK", "fail": "X", "skip": "o", "warn": "!",
        "dot": "*", "ptr": ">",
    }


def _spinner_frames() -> tuple[str, ...]:
    if _supports_unicode():
        return ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")
    return ("|", "/", "-", "\\")


def _box_width(preferred: int = 62) -> int:
    try:
        cols = shutil.get_terminal_size((80, 24)).columns
    except Exception:
        cols = 80
    return max(52, min(preferred, cols - 2))


def box_lines(title: str, rows: list[str], *, width: int = 62, sections: list[list[str]] | None = None) -> list[str]:
    """Build lines for a bordered cyan box. Pass `sections` instead of `rows` to put dividers between blocks."""
    w = _box_width(width)
    inner = w - 2
    ch = _box_chars()
    out: list[str] = [f"{CYAN}{ch['tl']}{ch['h'] * inner}{ch['tr']}{RESET}"]

    t_vis = len(_ANSI_RE.sub("", title))
    if t_vis >= inner:
        t_pad_l = 1
        t_pad_r = max(0, inner - t_vis - 1)
    else:
        t_pad_l = (inner - t_vis) // 2
        t_pad_r = inner - t_vis - t_pad_l
    out.append(f"{CYAN}{ch['v']}{RESET}{' ' * t_pad_l}{BOLD}{WHITE}{title}{RESET}{' ' * t_pad_r}{CYAN}{ch['v']}{RESET}")
    out.append(f"{CYAN}{ch['ml']}{ch['h'] * inner}{ch['mr']}{RESET}")

    blocks = sections if sections is not None else [rows]
    for b_idx, block in enumerate(blocks):
        if b_idx > 0:
            out.append(f"{CYAN}{ch['ml']}{ch['h'] * inner}{ch['mr']}{RESET}")
        for line in block:
            vis = _visible_len(line)
            if vis > inner:
                plain = _ANSI_RE.sub("", line)
                line = plain[: max(1, inner - 1)] + ("…" if _supports_unicode() else ".")
                vis = _visible_len(line)
            pad = max(0, inner - vis)
            out.append(f"{CYAN}{ch['v']}{RESET}{line}{' ' * pad}{CYAN}{ch['v']}{RESET}")

    out.append(f"{CYAN}{ch['bl']}{ch['h'] * inner}{ch['br']}{RESET}")
    return out


def format_status_row(state: str, label: str, msg: str, dur: str = "", tick: int = 0) -> str:
    ch = _box_chars()
    frames = _spinner_frames()
    if state == "spin":
        icon, col = frames[tick % len(frames)], CYAN
    elif state == "warn_spin":
        icon, col = frames[tick % len(frames)], YELLOW
    elif state == "ok":
        icon, col = ch["ok"], GREEN
    elif state == "fail":
        icon, col = ch["fail"], RED
    elif state == "warn":
        icon, col = ch["warn"], YELLOW
    else:
        icon, col = ch["skip"], DIM

    dur_part = f" {DIM}({dur}){RESET}" if dur else ""
    msg_part = f"{DIM}{msg}{RESET}" if state == "skip" else msg
    return f"  {col}{icon}{RESET} {label:<16} {msg_part}{dur_part}"


def read_key(timeout: float | None = None) -> str:
    """Read a single logical keypress cross-platform (`UP`, `DOWN`, `SPACE`, `ENTER`, `ESC`, etc.)."""
    if os.name == "nt":
        import msvcrt
        deadline = None if timeout is None else (time.monotonic() + timeout)
        while True:
            if msvcrt.kbhit():
                ch = msvcrt.getwch()
                if ch in ("\x00", "\xe0"):
                    ext = msvcrt.getwch()
                    return {"H": "UP", "P": "DOWN", "K": "LEFT", "M": "RIGHT"}.get(ext, "")
                if ch == "\x03":
                    return "CTRL_C"
                if ch == "\x1b":
                    return "ESC"
                if ch in ("\r", "\n"):
                    return "ENTER"
                if ch == " ":
                    return "SPACE"
                up = ch.upper()
                if up == "K":
                    return "UP"
                if up == "J":
                    return "DOWN"
                return up
            if deadline is not None and time.monotonic() >= deadline:
                return ""
            time.sleep(0.02)

    import select
    import termios
    import tty

    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        r, _, _ = select.select([fd], [], [], timeout)
        if not r:
            return ""
        b1 = os.read(fd, 1)
        if not b1:
            return "EOF"
        if b1 == b"\x03":
            return "CTRL_C"
        if b1 == b"\x1b":
            r2, _, _ = select.select([fd], [], [], 0.05)
            if not r2:
                return "ESC"
            b2 = os.read(fd, 1)
            if b2 in (b"[", b"O"):
                r3, _, _ = select.select([fd], [], [], 0.05)
                if not r3:
                    return "ESC"
                b3 = os.read(fd, 1)
                return {b"A": "UP", b"B": "DOWN", b"C": "RIGHT", b"D": "LEFT"}.get(b3, "")
            return "ESC"
        if b1 in (b"\r", b"\n"):
            return "ENTER"
        if b1 == b" ":
            return "SPACE"
        ch = b1.decode("utf-8", errors="ignore").upper()
        if ch == "K":
            return "UP"
        if ch == "J":
            return "DOWN"
        return ch
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


@contextmanager
def _hidden_cursor() -> Iterator[None]:
    if ui_is_live():
        sys.stdout.write("\x1b[?25l")
        sys.stdout.flush()
    try:
        yield
    finally:
        if ui_is_live():
            sys.stdout.write("\x1b[?25h")
            sys.stdout.flush()


def _redraw_lines(prev_count: int, lines: list[str]) -> int:
    buf: list[str] = []
    if prev_count > 0:
        buf.append(f"\x1b[{prev_count}A\r")
    for ln in lines:
        buf.append(f"{ln}\x1b[K\n")
    sys.stdout.write("".join(buf))
    sys.stdout.flush()
    return len(lines)


def _clear_drawn_lines(prev_count: int) -> None:
    if prev_count > 0:
        sys.stdout.write(f"\x1b[{prev_count}A\r\x1b[J")
        sys.stdout.flush()


def prompt_mode_tui() -> str | None:
    """Interactive arrow-key / 1-2 menu returning 'local', 'crossplay', or None on cancel."""
    options = [
        ("local", "Local", "LAN / localhost only"),
        ("crossplay", "Crossplay", "Playit.gg / Tailscale / Azure Relay"),
    ]
    cursor = 0
    ch = _box_chars()
    lines_drawn = 0
    with _hidden_cursor():
        while True:
            rows = ["", f"  {BOLD}Select your server hosting mode{RESET}", ""]
            for idx, (_key, title, desc) in enumerate(options):
                if idx == cursor:
                    ptr = f"{CYAN}{BOLD}{ch['ptr']}{RESET}"
                    lbl = f"{BOLD}{WHITE}[{idx+1}] {title:<11}{RESET} {DIM}{desc}{RESET}"
                else:
                    ptr = " "
                    lbl = f"[{idx+1}] {title:<11} {DIM}{desc}{RESET}"
                rows.append(f"    {ptr} {lbl}")
            rows.extend([
                "",
                f"  {DIM}Up/Down / 1-2 Select   Enter Confirm   Esc Cancel{RESET}",
            ])
            lines = box_lines("MC SERVER • HOSTING MODE", rows, width=62)
            lines_drawn = _redraw_lines(lines_drawn, lines)

            key = read_key()
            if key in ("UP", "DOWN"):
                cursor = 1 - cursor
            elif key == "1":
                cursor = 0
            elif key == "2":
                cursor = 1
            elif key == "ENTER":
                _clear_drawn_lines(lines_drawn)
                return options[cursor][0]
            elif key in ("ESC", "Q", "CTRL_C", "EOF"):
                _clear_drawn_lines(lines_drawn)
                return None


def prompt_providers_tui(default_providers: tuple[str, ...] = ("tailscale",)) -> list[str] | None:
    """Interactive multi-select checkbox TUI for crossplay providers."""
    items = [
        ("playit", "Playit.gg", "Public tunnel"),
        ("tailscale", "Tailscale", "Private friends + UDP Voice Chat"),
        ("azure", "Azure / SSH Relay", "Custom relay_ssh host"),
    ]
    selected = [k in default_providers for k, _, _ in items]
    cursor = 1 if len(items) > 1 and selected[1] else 0
    warn_msg = ""
    ch = _box_chars()
    lines_drawn = 0
    with _hidden_cursor():
        while True:
            chosen_names = [title for idx, (_, title, _) in enumerate(items) if selected[idx]]
            rows = ["", f"  {BOLD}Select your hosting providers{RESET}", ""]
            for idx, (_key, title, desc) in enumerate(items):
                ptr = f"{CYAN}{BOLD}{ch['ptr']}{RESET}" if idx == cursor else " "
                mark = f"{GREEN}{BOLD}[{ch['ok']}]{RESET}" if selected[idx] else f"{DIM}[ ]{RESET}"
                padded = f"{title:<19}"
                name_fmt = f"{BOLD}{WHITE}{padded}{RESET}" if idx == cursor else padded
                rows.append(f"    {ptr} {mark} {name_fmt} {DIM}{desc}{RESET}")
            rows.append("")
            if chosen_names:
                rows.append(f"  {DIM}Selected:{RESET} {GREEN}{', '.join(chosen_names)}{RESET}")
            else:
                rows.append(f"  {DIM}Selected:{RESET} {YELLOW}None{RESET}")
            if warn_msg:
                rows.append(f"  {RED}{ch['warn']} {warn_msg}{RESET}")
            else:
                rows.append("")
            rows.extend([
                f"  {DIM}Up/Down Navigate   Space Toggle   A Select All{RESET}",
                f"  {DIM}N Clear All        Enter Confirm  Esc Cancel{RESET}",
            ])
            lines = box_lines("MC SERVER • CROSSPLAY", rows, width=68)
            lines_drawn = _redraw_lines(lines_drawn, lines)
            warn_msg = ""

            key = read_key()
            if key == "UP":
                cursor = (cursor - 1) % len(items)
            elif key == "DOWN":
                cursor = (cursor + 1) % len(items)
            elif key == "SPACE":
                selected[cursor] = not selected[cursor]
            elif key == "A":
                selected = [True, True, True]
            elif key == "N":
                selected = [False, False, False]
            elif key in ("1", "2", "3"):
                i = int(key) - 1
                cursor = i
                selected[i] = not selected[i]
            elif key == "ENTER":
                picked = [items[i][0] for i in range(len(items)) if selected[i]]
                if not picked:
                    warn_msg = "Select at least one provider"
                else:
                    _clear_drawn_lines(lines_drawn)
                    return picked
            elif key in ("ESC", "Q", "CTRL_C", "EOF"):
                _clear_drawn_lines(lines_drawn)
                return None


def detect_mc_log_stage(server_dir: str | Path, elapsed_s: float) -> str:
    """Inspect latest.log lightly for friendly live startup stage messages."""
    latest = Path(server_dir).expanduser() / "logs" / "latest.log"
    try:
        if latest.is_file():
            tail = latest.read_text(encoding="utf-8", errors="replace").splitlines()[-30:]
            joined = "\n".join(tail)
            if re.search(r"Done \(", joined):
                return "Server ready, verifying port..."
            if re.search(r"Preparing start region|Preparing level", joined):
                return "Loading world..."
            if re.search(r"Loading libraries|Unpacking|FabricLoader", joined):
                return "Loading mods & libraries..."
    except Exception:
        pass
    if elapsed_s > 25:
        return "Starting Minecraft (taking a bit longer)..."
    return "Starting Minecraft..."


def run_with_live_box(
    title: str,
    task_fn: Callable[[], Any],
    status_rows_fn: Callable[[float, int], list[str]],
    *,
    poll_interval: float = 0.12,
) -> tuple[Any, float]:
    """Execute blocking `task_fn()` in a worker thread while rendering an animated live box."""
    box_res: dict[str, Any] = {"done": False, "val": None, "err": None}

    def _worker() -> None:
        try:
            box_res["val"] = task_fn()
        except Exception as e:  # pragma: no cover - propagated below
            box_res["err"] = e
        finally:
            box_res["done"] = True

    t0 = time.monotonic()
    th = threading.Thread(target=_worker, daemon=True)
    th.start()

    tick = 0
    lines_drawn = 0
    with _hidden_cursor():
        while not box_res["done"]:
            elapsed = time.monotonic() - t0
            rows = [""] + status_rows_fn(elapsed, tick) + ["", f"  {DIM}Elapsed: {elapsed:.2f}s{RESET}"]
            lines = box_lines(title, rows, width=64)
            lines_drawn = _redraw_lines(lines_drawn, lines)
            tick += 1
            th.join(timeout=poll_interval)
        _clear_drawn_lines(lines_drawn)

    if box_res["err"] is not None:
        raise box_res["err"]
    return box_res["val"], (time.monotonic() - t0)


def print_startup_summary(
    cfg: dict[str, Any],
    mode: str,
    providers: list[str],
    prov_res: dict[str, Any],
    pid: int | None,
    elapsed_s: float,
    lan_ip: str,
    ts_info: dict[str, Any],
) -> None:
    """Print clean boxed STARTUP COMPLETE + JOINING ADDRESSES summary."""
    results = (prov_res or {}).get("results") or {}
    mc_port = int(cfg.get("mc_port") or 25565)
    vc_port = int(cfg.get("voicechat_port") or 24454)
    addrs = (prov_res or {}).get("addresses") or {}

    status_rows = [
        format_status_row("ok", "Minecraft Server", f"Ready (PID {pid})", f"{elapsed_s:.2f}s"),
    ]
    for pname, label in (("playit", "Playit.gg"), ("tailscale", "Tailscale"), ("azure", "Azure Relay")):
        if pname in providers:
            pres = results.get(pname) or {}
            st = "ok" if pres.get("ok") else "warn"
            status_rows.append(format_status_row(st, label, str(pres.get("msg") or "Active")))
        else:
            status_rows.append(format_status_row("skip", label, "Not selected"))

    status_rows.append(f"  {DIM}Cluster:{RESET} {cfg.get('cluster_id')}   {DIM}Mode:{RESET} {mode}   {DIM}Duration:{RESET} {elapsed_s:.2f}s")

    addr_rows = [
        f"  {BOLD}Local (This PC):{RESET}   localhost:{mc_port}",
    ]
    if lan_ip and lan_ip != "127.0.0.1":
        addr_rows.append(f"  {BOLD}Local LAN:{RESET}         {lan_ip}:{mc_port}")
    if "playit" in providers:
        addr_rows.append(f"  {BOLD}Playit.gg:{RESET}         {GREEN}{addrs.get('playit') or 'Check Playit tunnel output'}{RESET}")
    if "tailscale" in providers and ts_info.get("ipv4"):
        addr_rows.append(f"  {BOLD}Tailscale:{RESET}         {CYAN}{ts_info['ipv4']}:{mc_port}{RESET}")
        addr_rows.append(f"  {BOLD}Voice Chat (TS):{RESET}   {CYAN}{ts_info['ipv4']}:{vc_port} (UDP){RESET}")
    if "azure" in providers and addrs.get("azure"):
        addr_rows.append(f"  {BOLD}Relay / Azure:{RESET}     {addrs['azure']}")

    print()
    for ln in box_lines("STARTUP COMPLETE • JOINING ADDRESSES", [], width=64, sections=[status_rows, addr_rows]):
        print(ln)
    print()


def print_status_box(
    cfg: dict[str, Any],
    own: dict[str, Any],
    rt: dict[str, Any],
    ts: dict[str, Any] | None,
    cstate: tuple[bool, str, dict[str, Any]] | None,
    peer_rows: list[tuple[str, bool, str, dict[str, Any]]],
) -> None:
    """Print clean boxed colorized `mcserver status` report."""
    ch = _box_chars()
    running = bool(rt.get("running"))
    mc_badge = f"{GREEN}{ch['dot']} Running{RESET}" if running else f"{DIM}{ch['skip']} Stopped{RESET}"

    top_rows = [
        f"  {DIM}Host:{RESET}             {BOLD}{cfg['node_name']}{RESET} ({cfg['node_id']}, {cfg['os']})",
        f"  {DIM}Server Dir:{RESET}       {cfg['server_dir']}",
        f"  {DIM}Minecraft:{RESET}        {mc_badge}",
        f"  {DIM}Cluster:{RESET}          {cfg.get('cluster_id')} ({'Enabled' if cfg.get('enabled') else 'Standalone'})",
        f"  {DIM}Active Owner:{RESET}     {BOLD}{own.get('owner_name')}{RESET} ({own.get('owner_id')}, epoch {own.get('epoch')})",
        f"  {DIM}Transfer State:{RESET}   {own.get('transfer_state')}",
        f"  {DIM}Last Backup:{RESET}      {own.get('last_backup_file') or 'None recorded'}",
    ]

    tcp_ok = bool(rt.get("tcp_port_open"))
    udp_ok = bool(rt.get("udp_voicechat_open"))
    port_rows = [
        f"  {DIM}Java TCP {cfg['mc_port']}:{RESET}    " + (f"{GREEN}listening{RESET}" if tcp_ok else f"{DIM}not listening{RESET}"),
        f"  {DIM}Voice UDP {cfg['voicechat_port']}:{RESET}  " + (f"{GREEN}listening{RESET}" if udp_ok else f"{DIM}not listening{RESET}"),
    ]
    if ts is not None:
        ts_str = f"{GREEN}Connected ({ts['ipv4']}){RESET}" if ts.get("connected") else f"{YELLOW}{ts.get('backend_state')}{RESET}"
        pl_str = (cfg.get("providers") or {}).get("playit_address") or "Local agent"
        port_rows.append(f"  {DIM}Tailscale:{RESET}        {ts_str}")
        port_rows.append(f"  {DIM}Playit.gg:{RESET}        {pl_str}")

    sections = [top_rows, port_rows]

    if cstate is not None:
        ok_cs, msg_cs, cs = cstate
        if ok_cs:
            sync_s = str(cs.get("sync_state") or "-")
            sync_col = GREEN if sync_s == "synced" else YELLOW
            c_rows = [
                f"  {DIM}Cloud Owner:{RESET}      {BOLD}{cs.get('owner_name') or cs.get('owner_id') or '-'}{RESET} (epoch {cs.get('epoch')})",
                f"  {DIM}Cloud State:{RESET}      {cs.get('mc_state')} | {sync_col}{sync_s}{RESET}",
            ]
        else:
            c_rows = [f"  {DIM}Cloud Status:{RESET}     {RED}UNREACHABLE ({msg_cs}){RESET}"]
        sections.append(c_rows)

    if peer_rows:
        p_rows: list[str] = []
        for pid, ok_p, msg_p, pdata in peer_rows:
            if ok_p:
                pr = pdata.get("runtime") or {}
                po = pdata.get("ownership") or {}
                p_mc = "running" if pr.get("running") else "stopped"
                p_rows.append(f"  {GREEN}{ch['dot']} {pid}:{RESET} ONLINE | MC={p_mc} | owner={po.get('owner_id')} @ epoch {po.get('epoch')}")
            else:
                p_rows.append(f"  {RED}{ch['skip']} {pid}:{RESET} UNREACHABLE ({msg_p})")
        sections.append(p_rows)

    print()
    for ln in box_lines("MCSERVER STATUS", [], width=88, sections=sections):
        print(ln)
    print()
