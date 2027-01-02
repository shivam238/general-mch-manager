"""Cross-platform ANSI boxed TUI, animated spinner & progress renderer (Linux & Windows)."""
from __future__ import annotations

import os
import re
import shutil
import sys
import threading
import time
import unicodedata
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


def get_app_version() -> str:
    """Read PassMyWorld version string from pyproject.toml (empty if unavailable)."""
    try:
        pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
        if pyproject.is_file():
            for ln in pyproject.read_text(encoding="utf-8", errors="replace").splitlines():
                m = re.match(r'^\s*version\s*=\s*"([0-9A-Za-z._+-]+)"\s*$', ln)
                if m:
                    return m.group(1)
    except Exception:
        pass
    return ""


def set_terminal_title(title: str | None = None) -> None:
    """Set terminal window/tab title when stdout is an interactive TTY."""
    if os.environ.get("MCSERVER_PLAIN_UI", "0") == "1":
        return
    if title is None:
        ver = get_app_version()
        title = f"PassMyWorld v{ver}" if ver else "PassMyWorld"
    try:
        if sys.stdout.isatty():
            sys.stdout.write(f"\x1b]0;{title}\x07")
            sys.stdout.flush()
    except Exception:
        pass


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


def _char_display_width(ch: str) -> int:
    if unicodedata.combining(ch):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def _visible_len(text: str) -> int:
    plain = _ANSI_RE.sub("", text)
    if plain.isascii():
        return len(plain)
    return sum(_char_display_width(ch) for ch in plain)


def _box_chars() -> dict[str, str]:
    if _supports_unicode():
        return {
            "tl": "┌", "tr": "┐", "bl": "└", "br": "┘",
            "ml": "├", "mr": "┤", "h": "─", "v": "│",
            "ok": "✓", "fail": "✗", "skip": "○", "warn": "!",
            "dot": "●", "ptr": "❯",
            "bar_on": "█", "bar_off": "░", "pulse": "━", "track": "─",
        }
    return {
        "tl": "+", "tr": "+", "bl": "+", "br": "+",
        "ml": "+", "mr": "+", "h": "-", "v": "|",
        "ok": "OK", "fail": "X", "skip": "o", "warn": "!",
        "dot": "*", "ptr": ">",
        "bar_on": "#", "bar_off": "-", "pulse": "=", "track": "-",
    }


def _spinner_frames() -> tuple[str, ...]:
    if _supports_unicode():
        return ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")
    return ("|", "/", "-", "\\")


def _box_width(preferred: int = 68) -> int:
    try:
        cols = shutil.get_terminal_size((80, 24)).columns
    except Exception:
        cols = 80
    return min(preferred, max(24, cols - 2))


def _fit_line_for_box(line: str, inner: int) -> tuple[str, int]:
    """Clip visible text cleanly to `inner` without breaking ANSI sequences when not clipped."""
    vis = _visible_len(line)
    if vis <= inner:
        return line, vis
    ell = "…" if _supports_unicode() else "."
    plain = _ANSI_RE.sub("", line)
    budget = max(1, inner - 1)
    if plain.isascii():
        clipped = plain[:budget] + ell
        return clipped, len(clipped)
    out_chars: list[str] = []
    used = 0
    for ch in plain:
        cw = _char_display_width(ch)
        if used + cw > budget:
            break
        out_chars.append(ch)
        used += cw
    clipped = "".join(out_chars) + ell
    return clipped, used + _char_display_width(ell)


def box_lines(title: str, rows: list[str], *, width: int = 68, sections: list[list[str]] | None = None) -> list[str]:
    """Build lines for a bordered cyan box. Pass `sections` instead of `rows` to insert dividers."""
    w = _box_width(width)
    inner = w - 2
    ch = _box_chars()
    out: list[str] = [f"{CYAN}{ch['tl']}{ch['h'] * inner}{ch['tr']}{RESET}"]

    t_plain = _ANSI_RE.sub("", title)
    if len(t_plain) > inner - 2:
        t_plain = t_plain[: max(1, inner - 3)] + ("…" if _supports_unicode() else ".")
    t_pad_l = max(0, (inner - len(t_plain)) // 2)
    t_pad_r = max(0, inner - len(t_plain) - t_pad_l)
    out.append(f"{CYAN}{ch['v']}{RESET}{' ' * t_pad_l}{BOLD}{WHITE}{t_plain}{RESET}{' ' * t_pad_r}{CYAN}{ch['v']}{RESET}")
    out.append(f"{CYAN}{ch['ml']}{ch['h'] * inner}{ch['mr']}{RESET}")

    blocks = sections if sections is not None else [rows]
    for b_idx, block in enumerate(blocks):
        if b_idx > 0:
            out.append(f"{CYAN}{ch['ml']}{ch['h'] * inner}{ch['mr']}{RESET}")
        for line in block:
            fitted, vis = _fit_line_for_box(line, inner)
            pad = max(0, inner - vis)
            out.append(f"{CYAN}{ch['v']}{RESET}{fitted}{' ' * pad}{CYAN}{ch['v']}{RESET}")

    out.append(f"{CYAN}{ch['bl']}{ch['h'] * inner}{ch['br']}{RESET}")
    return out


def format_status_row(
    state: str,
    label: str,
    msg: str,
    dur: str = "",
    tick: int = 0,
    msg_width: int = 38,
) -> str:
    """Format a row with aligned icon/label; pads/clips `msg` to `msg_width` when > 0."""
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

    ell = "…" if _supports_unicode() else "."
    label_pad = f"{label[:17]:<17}"
    if msg_width > 0:
        msg_clean = msg if len(msg) <= msg_width else (msg[: max(1, msg_width - 1)] + ell)
        msg_pad = f"{msg_clean:<{msg_width}}"
    else:
        msg_pad = msg

    if state == "skip":
        msg_styled = f"{DIM}{msg_pad}{RESET}"
    elif state == "warn_spin" or state == "warn":
        msg_styled = f"{YELLOW}{msg_pad}{RESET}"
    else:
        msg_styled = msg_pad

    dur_part = f" {DIM}{dur:>7}{RESET}" if dur else ""
    return f"  {col}{icon}{RESET} {label_pad} {msg_styled}{dur_part}"


def render_progress_bar(pct: int, width: int = 22) -> str:
    ch = _box_chars()
    clamped = max(0, min(100, int(pct)))
    filled = int(round((clamped / 100.0) * width))
    empty = max(0, width - filled)
    return f"{GREEN}{ch['bar_on'] * filled}{DIM}{ch['bar_off'] * empty}{RESET} {BOLD}{clamped:3d}%{RESET}"


def render_pulse_bar(tick: int, width: int = 24, seg_len: int = 6) -> str:
    """Smooth back-and-forth sliding bar for indeterminate operations (booting/stopping)."""
    ch = _box_chars()
    span = max(1, width - seg_len)
    cycle = span * 2
    pos = tick % cycle
    offset = pos if pos <= span else (cycle - pos)
    left = ch["track"] * offset
    mid = ch["pulse"] * seg_len
    right = ch["track"] * max(0, width - offset - seg_len)
    return f"{DIM}{left}{RESET}{CYAN}{BOLD}{mid}{RESET}{DIM}{right}{RESET}"


def read_key(timeout: float | None = None) -> str:
    """Read a single logical keypress cross-platform (`UP`, `DOWN`, `SPACE`, `ENTER`, `ESC`, etc.)."""
    if os.name == "nt":
        import msvcrt
        deadline = None if timeout is None else (time.monotonic() + timeout)
        while True:
            try:
                if msvcrt.kbhit():
                    ch = msvcrt.getwch()
                    if ch in ("\x00", "\xe0"):
                        ext = msvcrt.getwch()
                        return {"H": "UP", "P": "DOWN", "K": "LEFT", "M": "RIGHT"}.get(ext, "")
                    if ch == "\x03":
                        return "CTRL_C"
                    if ch == "\x1b":
                        return "ESC"
                    if ch in ("\x08", "\x7f"):
                        return "BACKSPACE"
                    if ch in ("\r", "\n"):
                        return "ENTER"
                    if ch == " ":
                        return "SPACE"
                    up = ch.upper()
                    if up in ("K", "W"):
                        return "UP"
                    if up in ("J", "S"):
                        return "DOWN"
                    return up
                if deadline is not None and time.monotonic() >= deadline:
                    return ""
                time.sleep(0.02)
            except KeyboardInterrupt:
                return "CTRL_C"

    import select
    fd = sys.stdin.fileno()
    try:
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
                if b3 in (b"A", b"B", b"C", b"D"):
                    return {b"A": "UP", b"B": "DOWN", b"C": "RIGHT", b"D": "LEFT"}[b3]
                # Drain multi-byte CSI tail (e.g. Delete '\x1b[3~', Ctrl+Arrow '\x1b[1;5C') so trailing chars never leak
                if b2 == b"[":
                    cur_b = b3
                    for _ in range(12):
                        if 0x40 <= cur_b[0] <= 0x7E:
                            break
                        r_tail, _, _ = select.select([fd], [], [], 0.02)
                        if not r_tail:
                            break
                        cur_b = os.read(fd, 1)
                        if not cur_b:
                            break
                return ""
            return "ESC"
        if b1 in (b"\x7f", b"\x08"):
            return "BACKSPACE"
        if b1 in (b"\r", b"\n"):
            return "ENTER"
        if b1 == b" ":
            return "SPACE"
        ch = b1.decode("utf-8", errors="ignore").upper()
        if ch in ("K", "W"):
            return "UP"
        if ch in ("J", "S"):
            return "DOWN"
        return ch
    except KeyboardInterrupt:
        return "CTRL_C"


@contextmanager
def _terminal_cbreak() -> Iterator[None]:
    if os.name == "nt" or not ui_is_live():
        yield
        return
    import termios
    import tty

    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        yield
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


@contextmanager
def _hidden_cursor() -> Iterator[None]:
    live = ui_is_live()
    if live:
        sys.stdout.write("\x1b[?25l")
        sys.stdout.flush()
    try:
        yield
    finally:
        if live:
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


def prompt_mode_tui(default_mode: str = "local") -> str | None:
    """Interactive arrow-key / 1-2 menu returning 'local', 'crossplay', or None on cancel."""
    options = [
        ("local", "Local", "LAN / localhost only"),
        ("crossplay", "Crossplay", "Tailscale / Playit.gg / Azure Relay"),
    ]
    cursor = 1 if default_mode == "crossplay" else 0
    ch = _box_chars()
    lines_drawn = 0
    with _hidden_cursor(), _terminal_cbreak():
        while True:
            rows = ["", f"  {BOLD}Select your server hosting mode{RESET}", ""]
            for idx, (_key, title, desc) in enumerate(options):
                padded = f"[{idx+1}] {title:<13}"
                if idx == cursor:
                    ptr = f"{CYAN}{BOLD}{ch['ptr']}{RESET}"
                    lbl = f"{BOLD}{WHITE}{padded}{RESET} {desc}"
                else:
                    ptr = " "
                    lbl = f"{padded} {DIM}{desc}{RESET}"
                rows.append(f"    {ptr} {lbl}")
            rows.extend([
                "",
                f"  {DIM}Up/Down or 1/2 Select   Enter/→ Next   Esc/← Back{RESET}",
            ])
            lines = box_lines("MC SERVER • HOSTING MODE", rows, width=68)
            lines_drawn = _redraw_lines(lines_drawn, lines)

            key = read_key()
            if key in ("UP", "DOWN"):
                cursor = 1 - cursor
            elif key == "1":
                cursor = 0
            elif key == "2":
                cursor = 1
            elif key in ("ENTER", "RIGHT"):
                _clear_drawn_lines(lines_drawn)
                return options[cursor][0]
            elif key in ("ESC", "LEFT", "BACKSPACE", "Q", "CTRL_C", "EOF"):
                _clear_drawn_lines(lines_drawn)
                return None


def prompt_providers_tui(default_providers: tuple[str, ...] = ("tailscale",)) -> list[str] | None:
    """Interactive multi-select checkbox TUI for crossplay providers."""
    items = [
        ("playit", "Playit.gg", "Public tunnel"),
        ("tailscale", "Tailscale", "Private mesh + UDP Voice Chat"),
        ("azure", "Azure / SSH Relay", "Custom SSH relay host"),
    ]
    selected = [k in default_providers for k, _, _ in items]
    cursor = 1 if len(items) > 1 and selected[1] else 0
    warn_msg = ""
    ch = _box_chars()
    lines_drawn = 0
    with _hidden_cursor(), _terminal_cbreak():
        while True:
            chosen_names = [title for idx, (_, title, _) in enumerate(items) if selected[idx]]
            rows = ["", f"  {BOLD}Select your hosting providers{RESET}", ""]
            for idx, (_key, title, desc) in enumerate(items):
                ptr = f"{CYAN}{BOLD}{ch['ptr']}{RESET}" if idx == cursor else " "
                mark = f"{GREEN}{BOLD}[{ch['ok']}]{RESET}" if selected[idx] else f"{DIM}[ ]{RESET}"
                padded = f"{title:<19}"
                name_fmt = f"{BOLD}{WHITE}{padded}{RESET}" if idx == cursor else padded
                desc_fmt = desc if idx == cursor else f"{DIM}{desc}{RESET}"
                rows.append(f"    {ptr} {mark} {name_fmt} {desc_fmt}")
            rows.append("")
            if chosen_names:
                rows.append(f"  {DIM}Selected:{RESET} {GREEN}{BOLD}{', '.join(chosen_names)}{RESET}")
            else:
                rows.append(f"  {DIM}Selected:{RESET} {YELLOW}None{RESET}")
            if warn_msg:
                rows.append(f"  {RED}{ch['warn']} {warn_msg}{RESET}")
            else:
                rows.append("")
            rows.extend([
                f"  {DIM}Up/Down Navigate   Space Toggle   A Select All{RESET}",
                f"  {DIM}N Clear All        Enter/→ Confirm  Esc/← Back{RESET}",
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
            elif key in ("ENTER", "RIGHT"):
                picked = [items[i][0] for i in range(len(items)) if selected[i]]
                if not picked:
                    warn_msg = "Select at least one provider"
                else:
                    _clear_drawn_lines(lines_drawn)
                    return picked
            elif key in ("ESC", "LEFT", "BACKSPACE", "Q", "CTRL_C", "EOF"):
                _clear_drawn_lines(lines_drawn)
                return None


def prompt_menu_tui(
    title: str,
    options: list[tuple[str, str, str]],
    *,
    header_fn: Callable[[], list[str]] | None = None,
    footer: str | None = None,
    default_key: str = "",
    poll_seconds: float | None = None,
    allow_back: bool = False,
    allow_forward: bool = True,
) -> str | None:
    """Render an interactive arrow-key / number menu and return the chosen key or None on cancel."""
    if not options:
        return None
    if footer is not None:
        eff_footer = footer
    elif allow_back:
        eff_footer = (
            "Up/Down Navigate   1-9 Select   Enter/→ Open   Esc/← Back"
            if allow_forward
            else "Up/Down Navigate   1-9 Select   Enter Confirm   Esc/← Back"
        )
    else:
        eff_footer = (
            "Up/Down Navigate   1-9 Select   Enter/→ Open   Esc Quit"
            if allow_forward
            else "Up/Down Navigate   1-9 Select   Enter Confirm   Esc Quit"
        )
    back_keys = ("ESC", "LEFT", "BACKSPACE", "Q", "CTRL_C", "EOF") if allow_back else ("ESC", "Q", "CTRL_C", "EOF")
    cursor = 0
    if default_key:
        for idx, (k, _lbl, _desc) in enumerate(options):
            if k == default_key:
                cursor = idx
                break
    ch = _box_chars()
    lines_drawn = 0
    with _hidden_cursor(), _terminal_cbreak():
        while True:
            hdr_rows = list(header_fn() or []) if header_fn is not None else []
            opt_rows: list[str] = [""]
            for idx, (_key, label, desc) in enumerate(options):
                num_tag = f"[{idx + 1}]" if idx < 9 else " · "
                padded = f"{num_tag} {label:<22}"
                if idx == cursor:
                    ptr = f"{CYAN}{BOLD}{ch['ptr']}{RESET}"
                    opt_rows.append(f"  {ptr} {BOLD}{WHITE}{padded}{RESET} {desc}")
                else:
                    opt_rows.append(f"    {padded} {DIM}{desc}{RESET}")
            opt_rows.extend(["", f"  {DIM}{eff_footer}{RESET}"])
            sections = [hdr_rows, opt_rows] if hdr_rows else [opt_rows]
            lines = box_lines(title, [], width=88, sections=sections)
            lines_drawn = _redraw_lines(lines_drawn, lines)

            key = read_key(timeout=poll_seconds)
            if not key:
                continue
            if key == "UP":
                cursor = (cursor - 1) % len(options)
            elif key == "DOWN":
                cursor = (cursor + 1) % len(options)
            elif key in ("1", "2", "3", "4", "5", "6", "7", "8", "9"):
                idx_pick = int(key) - 1
                if idx_pick < len(options):
                    cursor = idx_pick
            elif key == "ENTER" or (allow_forward and key == "RIGHT" and options[cursor][0] not in ("__back__", "quit")):
                _clear_drawn_lines(lines_drawn)
                return options[cursor][0]
            elif key in back_keys:
                _clear_drawn_lines(lines_drawn)
                return None


def detect_mc_log_stage(server_dir: str | Path, elapsed_s: float) -> str:
    """Inspect latest.log lightly for steady, accurate live startup stage messages."""
    latest = Path(server_dir).expanduser() / "logs" / "latest.log"
    try:
        if latest.is_file():
            with open(latest, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                sz = fh.tell()
                fh.seek(max(0, sz - 8192), os.SEEK_SET)
                tail = fh.read().decode("utf-8", errors="replace").splitlines()[-30:]
            joined = "\n".join(tail)
            if re.search(r"Done \(", joined):
                return "Server ready, verifying port..."
            if re.search(r"Voice chat server started", joined):
                return "Voice Chat ready..."
            if re.search(r"Preparing start region|Preparing level", joined):
                return "Loading world chunks..."
            if re.search(r"Loading libraries|Unpacking|FabricLoader", joined):
                return "Loading mods & plugins..."
    except Exception:
        pass
    if elapsed_s > 25:
        return "Starting Minecraft (slow)..."
    return "Starting Minecraft..."


def run_with_live_box(
    title: str,
    task_fn: Callable[[], Any],
    status_rows_fn: Callable[[float, int], list[str]],
    *,
    poll_interval: float = 0.08,
) -> tuple[Any, float]:
    """Execute blocking `task_fn()` in a worker thread while rendering a smooth 12.5 FPS live box."""
    box_res: dict[str, Any] = {"done": False, "val": None, "err": None}

    def _worker() -> None:
        try:
            box_res["val"] = task_fn()
        except Exception as e:  # pragma: no cover
            box_res["err"] = e
        finally:
            box_res["done"] = True

    t0 = time.monotonic()
    th = threading.Thread(target=_worker, daemon=True)
    th.start()

    tick = 0
    lines_drawn = 0
    with _hidden_cursor(), _terminal_cbreak():
        try:
            while not box_res["done"]:
                elapsed = time.monotonic() - t0
                footer = f"  {render_pulse_bar(tick, width=28)}   {DIM}Elapsed: {elapsed:5.1f}s{RESET}"
                rows = [""] + status_rows_fn(elapsed, tick) + ["", footer]
                lines = box_lines(title, rows, width=70)
                lines_drawn = _redraw_lines(lines_drawn, lines)
                tick += 1
                th.join(timeout=poll_interval)
        finally:
            _clear_drawn_lines(lines_drawn)

    if box_res["err"] is not None:
        raise box_res["err"]
    return box_res["val"], (time.monotonic() - t0)


def run_with_progress_box(
    title: str,
    task_fn: Callable[[Callable[[int, str], None]], Any],
    *,
    label: str = "Sync / Archive",
    poll_interval: float = 0.08,
) -> tuple[Any, float]:
    """Run a task accepting `progress_cb(pct, msg)` inside one steady live progress box."""
    if not ui_is_live():
        t0 = time.monotonic()
        res = task_fn(lambda pct, msg: print(f"  [{pct:3d}%] {msg}", flush=True))
        return res, (time.monotonic() - t0)

    state_lock = threading.Lock()
    prog: dict[str, Any] = {"pct": 0, "msg": "Preparing...", "done": False, "val": None, "err": None}

    def _cb(pct: int, msg: str) -> None:
        with state_lock:
            prog["pct"] = max(0, min(100, int(pct)))
            prog["msg"] = str(msg or "").strip()

    def _worker() -> None:
        try:
            prog["val"] = task_fn(_cb)
        except Exception as e:  # pragma: no cover
            prog["err"] = e
        finally:
            with state_lock:
                prog["done"] = True

    t0 = time.monotonic()
    th = threading.Thread(target=_worker, daemon=True)
    th.start()

    tick = 0
    lines_drawn = 0
    with _hidden_cursor(), _terminal_cbreak():
        try:
            while True:
                with state_lock:
                    done = bool(prog["done"])
                    pct = int(prog["pct"])
                    msg = str(prog["msg"])
                if done:
                    break
                elapsed = time.monotonic() - t0
                rows = [
                    "",
                    format_status_row("spin", label, msg, f"{elapsed:5.1f}s", tick=tick, msg_width=38),
                    "",
                    f"  {render_progress_bar(pct, width=28)}   {DIM}Elapsed: {elapsed:5.1f}s{RESET}",
                ]
                lines = box_lines(title, rows, width=74)
                lines_drawn = _redraw_lines(lines_drawn, lines)
                tick += 1
                th.join(timeout=poll_interval)
        finally:
            _clear_drawn_lines(lines_drawn)

    if prog["err"] is not None:
        raise prog["err"]
    return prog["val"], (time.monotonic() - t0)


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
    vc_port = 0 if str(cfg.get("voicechat_port")) == "0" else int(cfg.get("voicechat_port") or 24454)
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
        playit_ok = bool((results.get("playit") or {}).get("ok"))
        if playit_ok:
            pl_val = str(addrs.get("playit") or "Running (check Playit dashboard)")
            addr_rows.append(f"  {BOLD}Playit.gg:{RESET}         {GREEN}{pl_val}{RESET}")
            pl_ip = str(addrs.get("playit_ip") or "").strip()
            if pl_ip and pl_ip != pl_val:
                addr_rows.append(f"  {BOLD}Playit Direct IP:{RESET}  {GREEN}{pl_ip}{RESET}")
        else:
            addr_rows.append(f"  {BOLD}Playit.gg:{RESET}         {YELLOW}Not running (start failed){RESET}")
    if "tailscale" in providers and ts_info.get("ipv4"):
        addr_rows.append(f"  {BOLD}Tailscale:{RESET}         {CYAN}{ts_info['ipv4']}:{mc_port}{RESET}")
        if vc_port > 0:
            addr_rows.append(f"  {BOLD}Voice Chat (TS):{RESET}   {CYAN}{ts_info['ipv4']}:{vc_port} (UDP){RESET}")
    if addrs.get("duckdns"):
        addr_rows.append(f"  {BOLD}Domain (DDNS):{RESET}     {GREEN}{addrs['duckdns']}{RESET}")
    if "azure" in providers and addrs.get("azure"):
        addr_rows.append(f"  {BOLD}Relay / Azure:{RESET}     {addrs['azure']}")

    print()
    for ln in box_lines("STARTUP COMPLETE • JOINING ADDRESSES", [], width=70, sections=[status_rows, addr_rows]):
        print(ln)
    print()


def _wrap_plain(text: str, max_width: int) -> list[str]:
    """Wrap text cleanly to `max_width` without losing characters."""
    s = str(text)
    w = max(8, int(max_width))
    if len(s) <= w:
        return [s]
    out: list[str] = []
    while s:
        if len(s) <= w:
            out.append(s)
            break
        cut = max(s.rfind(" ", 0, w + 1), s.rfind("/", 0, w + 1), s.rfind("\\", 0, w + 1))
        if cut <= w // 3:
            cut = w
        else:
            cut += 1 if s[cut] in ("/", "\\") else 0
        chunk = s[:cut].rstrip()
        if not chunk:
            chunk = s[:w]
            cut = w
        out.append(chunk)
        s = s[cut:].lstrip()
    return out


def _kv_wrapped_rows(
    label: str,
    value: str,
    *,
    inner_width: int,
    label_col: int = 18,
    value_prefix: str = "",
    value_suffix: str = "",
) -> list[str]:
    """Format a key-value row with exact label column alignment and clean wrapping instead of truncation."""
    lbl_text = f"{label}"
    lbl_pad = f"{lbl_text:<{label_col}}"
    max_val = max(16, inner_width - 4 - len(lbl_pad))
    plain_val = _ANSI_RE.sub("", value)
    if len(plain_val) <= max_val:
        return [f"  {DIM}{lbl_pad}{RESET}{value_prefix}{value}{value_suffix}"]
    chunks = _wrap_plain(plain_val, max_val)
    indent = " " * (2 + len(lbl_pad))
    rows = [f"  {DIM}{lbl_pad}{RESET}{value_prefix}{chunks[0]}{value_suffix}"]
    for ch_line in chunks[1:]:
        rows.append(f"{indent}{value_prefix}{ch_line}{value_suffix}")
    return rows


def resolve_active_host_info(
    cfg: dict[str, Any],
    own: dict[str, Any],
    rt: dict[str, Any],
    ts: dict[str, Any] | None,
    cstate: tuple[bool, str, dict[str, Any]] | None,
    peer_rows: list[tuple[str, bool, str, dict[str, Any]]],
    *,
    playit_running: bool | None = None,
    playit_address: str | None = None,
) -> dict[str, Any] | None:
    """Resolve who is actively hosting Minecraft right now and which joining addresses players should use."""
    mc_port = int(cfg.get("mc_port") or 25565)
    vc_port = 0 if str(cfg.get("voicechat_port")) == "0" else int(cfg.get("voicechat_port") or 24454)

    if rt.get("running"):
        addrs = dict(own.get("joining_addresses") or {})
        if ts and ts.get("connected") and ts.get("ipv4"):
            addrs.setdefault("tailscale", f"{ts['ipv4']}:{mc_port}")
            if rt.get("udp_voicechat_open"):
                addrs.setdefault("voicechat_tailscale", f"{ts['ipv4']}:{vc_port} (UDP)")
        if playit_running and playit_address:
            if "playit" not in addrs or (":" not in str(addrs["playit"]) and not addrs.get("playit_ip")):
                from utils.providers_win import resolve_playit_join_endpoints
                ep_pl = resolve_playit_join_endpoints(str(addrs.get("playit") or playit_address).strip())
                if ep_pl.get("playit"):
                    addrs["playit"] = ep_pl["playit"]
                if ep_pl.get("playit_ip"):
                    addrs.setdefault("playit_ip", ep_pl["playit_ip"])
        addrs.setdefault("local", f"localhost:{mc_port}")
        return {
            "is_self": True,
            "node_id": str(cfg.get("node_id") or ""),
            "label": f"{cfg.get('node_name') or cfg.get('node_id')} (THIS PC)",
            "addresses": addrs,
            "active_providers": list(own.get("active_providers") or []),
            "reachable": True,
        }

    peers_cfg = cfg.get("peers") or {}
    for pid, ok_p, _msg_p, pdata in peer_rows:
        if not ok_p:
            continue
        pr = pdata.get("runtime") or {}
        if not pr.get("running"):
            continue
        po = pdata.get("ownership") or {}
        p_meta = peers_cfg.get(pid) if isinstance(peers_cfg, dict) else {}
        pname = str((p_meta or {}).get("name") or po.get("owner_name") or pid)
        addrs = dict(po.get("joining_addresses") or {})
        if addrs.get("playit") and (":" not in str(addrs["playit"]) or not addrs.get("playit_ip")):
            from utils.providers_win import resolve_playit_join_endpoints
            ep_pl = resolve_playit_join_endpoints(str(addrs["playit"]).strip())
            if ep_pl.get("playit"):
                addrs["playit"] = ep_pl["playit"]
            if ep_pl.get("playit_ip"):
                addrs.setdefault("playit_ip", ep_pl["playit_ip"])
        if "tailscale" not in addrs:
            ep_raw = str(pdata.get("_endpoint") or "")
            ep_ip = ep_raw.rsplit(":", 1)[0] if ":" in ep_raw else ep_raw
            ts_ip = str((p_meta or {}).get("tailscale_ip") or "").strip()
            best_ip = ts_ip or (ep_ip if ep_ip.startswith("100.") else "")
            if best_ip:
                addrs["tailscale"] = f"{best_ip}:{mc_port}"
                if pr.get("udp_voicechat_open"):
                    addrs.setdefault("voicechat_tailscale", f"{best_ip}:{vc_port} (UDP)")
        return {
            "is_self": False,
            "node_id": pid,
            "label": f"{pname} ({pid})",
            "addresses": addrs,
            "active_providers": list(po.get("active_providers") or []),
            "reachable": True,
        }

    if not rt.get("running") and str(own.get("mc_state") or "") == "paused":
        addrs = dict(own.get("joining_addresses") or {})
        addrs.setdefault("local", f"localhost:{mc_port}")
        return {
            "is_self": True,
            "paused": True,
            "node_id": str(cfg.get("node_id") or ""),
            "label": f"{cfg.get('node_name') or cfg.get('node_id')} (THIS PC — PAUSED)",
            "addresses": addrs,
            "active_providers": list(own.get("active_providers") or []),
            "reachable": True,
        }

    if cstate is not None and cstate[0]:
        cs = cstate[2] or {}
        if str(cs.get("mc_state") or "") == "running":
            cid = str(cs.get("owner_id") or "")
            cname = str(cs.get("owner_name") or cid)
            p_meta = (peers_cfg.get(cid) if isinstance(peers_cfg, dict) else {}) or {}
            addrs = dict(cs.get("joining_addresses") or {}) if isinstance(cs.get("joining_addresses"), dict) else {}
            if "tailscale" not in addrs:
                ts_ip = str(p_meta.get("tailscale_ip") or "").strip()
                if not ts_ip:
                    for ep in (p_meta.get("endpoints") or []):
                        h = str(ep).rsplit(":", 1)[0]
                        if h.startswith("100."):
                            ts_ip = h
                            break
                if ts_ip:
                    addrs["tailscale"] = f"{ts_ip}:{mc_port}"
            return {
                "is_self": False,
                "node_id": cid,
                "label": f"{cname} ({cid}) [peer agent unreachable]",
                "addresses": addrs,
                "active_providers": list(cs.get("active_providers") or []),
                "reachable": False,
            }
    return None


def format_pause_summary(own: dict[str, Any]) -> str:
    """Human-readable status description for a paused Minecraft server."""
    if own.get("paused_force"):
        return "Paused (--force, no timeout)"
    until_raw = own.get("paused_until_epoch")
    if until_raw is None:
        return "Paused (providers active)"
    try:
        until_ts = float(until_raw)
        rem = max(0, int(until_ts - time.time()))
    except (TypeError, ValueError):
        return "Paused (providers active)"
    mins, secs = divmod(rem, 60)
    if mins and secs:
        rem_txt = f"{mins}m {secs:02d}s"
    elif mins:
        rem_txt = f"{mins}m 00s"
    else:
        rem_txt = f"{secs}s"
    exp_clock = time.strftime("%H:%M:%S", time.localtime(until_ts))
    return f"Paused (services auto-off in {rem_txt} · at {exp_clock})"


def print_status_box(
    cfg: dict[str, Any],
    own: dict[str, Any],
    rt: dict[str, Any],
    ts: dict[str, Any] | None,
    cstate: tuple[bool, str, dict[str, Any]] | None,
    peer_rows: list[tuple[str, bool, str, dict[str, Any]]],
    *,
    playit_running: bool | None = None,
    playit_address: str | None = None,
) -> None:
    """Print clean boxed colorized `mcserver status` report."""
    ch = _box_chars()
    w = _box_width(98)
    inner = w - 2
    lbl_w = 18
    running = bool(rt.get("running"))
    is_paused = (not running) and str(own.get("mc_state") or "") == "paused"
    if running:
        mc_badge = f"{GREEN}{ch['dot']} Running{RESET}"
    elif is_paused:
        mc_badge = f"{YELLOW}{ch['dot']} {format_pause_summary(own)}{RESET}"
    else:
        mc_badge = f"{DIM}{ch['skip']} Stopped{RESET}"

    top_rows: list[str] = []
    top_rows.extend(_kv_wrapped_rows("Host:", f"{cfg['node_name']} ({cfg['node_id']}, {cfg['os']})", inner_width=inner, label_col=lbl_w, value_prefix=BOLD, value_suffix=RESET))
    top_rows.extend(_kv_wrapped_rows("Server Dir:", str(cfg["server_dir"]), inner_width=inner, label_col=lbl_w))
    top_rows.append(f"  {DIM}{'Minecraft:':<{lbl_w}}{RESET}{mc_badge}")
    top_rows.extend(_kv_wrapped_rows("Cluster:", f"{cfg.get('cluster_id')} ({'Enabled' if cfg.get('enabled') else 'Standalone'})", inner_width=inner, label_col=lbl_w))
    top_rows.extend(_kv_wrapped_rows("Active Owner:", f"{own.get('owner_name')} ({own.get('owner_id')}, epoch {own.get('epoch')})", inner_width=inner, label_col=lbl_w))
    top_rows.extend(_kv_wrapped_rows("Transfer State:", str(own.get("transfer_state")), inner_width=inner, label_col=lbl_w))
    top_rows.extend(_kv_wrapped_rows("Last Backup:", str(own.get("last_backup_file") or "None recorded"), inner_width=inner, label_col=lbl_w))

    active_host = resolve_active_host_info(
        cfg, own, rt, ts, cstate, peer_rows,
        playit_running=playit_running, playit_address=playit_address,
    )
    sections = [top_rows]

    if active_host is not None:
        h_rows: list[str] = []
        h_rows.extend(_kv_wrapped_rows("Hosting Now:", f"{ch['dot']} {active_host['label']}", inner_width=inner, label_col=lbl_w, value_prefix=f"{GREEN}{BOLD}", value_suffix=RESET))
        addrs = active_host.get("addresses") or {}
        provs = set(active_host.get("active_providers") or [])
        if addrs.get("playit"):
            h_rows.extend(_kv_wrapped_rows("Join (Playit):", str(addrs["playit"]), inner_width=inner, label_col=lbl_w, value_prefix=f"{GREEN}{BOLD}", value_suffix=RESET))
            if addrs.get("playit_ip") and str(addrs["playit_ip"]) != str(addrs["playit"]):
                h_rows.extend(_kv_wrapped_rows("Playit Direct IP:", str(addrs["playit_ip"]), inner_width=inner, label_col=lbl_w, value_prefix=f"{GREEN}{BOLD}", value_suffix=RESET))
        elif "playit" not in provs and not active_host["is_self"] and active_host.get("reachable"):
            h_rows.extend(_kv_wrapped_rows("Join (Playit):", "Not active on host (Tailscale only)", inner_width=inner, label_col=lbl_w, value_prefix=DIM, value_suffix=RESET))
        if addrs.get("tailscale"):
            h_rows.extend(_kv_wrapped_rows("Join (Tailscale):", str(addrs["tailscale"]), inner_width=inner, label_col=lbl_w, value_prefix=f"{CYAN}{BOLD}", value_suffix=RESET))
        if addrs.get("voicechat_tailscale"):
            h_rows.extend(_kv_wrapped_rows("Voice Chat (TS):", str(addrs["voicechat_tailscale"]), inner_width=inner, label_col=lbl_w, value_prefix=CYAN, value_suffix=RESET))
        if addrs.get("duckdns"):
            h_rows.extend(_kv_wrapped_rows("Join (DDNS):", str(addrs["duckdns"]), inner_width=inner, label_col=lbl_w, value_prefix=f"{GREEN}{BOLD}", value_suffix=RESET))
        if addrs.get("azure"):
            h_rows.extend(_kv_wrapped_rows("Join (Azure):", str(addrs["azure"]), inner_width=inner, label_col=lbl_w, value_prefix=CYAN, value_suffix=RESET))
        if active_host["is_self"]:
            lan_val = str(addrs.get("lan") or "").strip()
            loc_val = str(addrs.get("local") or f"localhost:{cfg['mc_port']}").strip()
            combo = f"{loc_val}  |  {lan_val}" if lan_val and not lan_val.startswith("127.0.0.1:") else loc_val
            h_rows.extend(_kv_wrapped_rows("Local / LAN:", combo, inner_width=inner, label_col=lbl_w))
        sections.append(h_rows)

    tcp_ok = bool(rt.get("tcp_port_open"))
    udp_ok = bool(rt.get("udp_voicechat_open"))
    port_rows: list[str] = [
        f"  {DIM}{('Java TCP ' + str(cfg['mc_port']) + ':'):<{lbl_w}}{RESET}" + (f"{GREEN}listening{RESET}" if tcp_ok else f"{DIM}not listening{RESET}"),
        f"  {DIM}{('Voice UDP ' + str(cfg['voicechat_port']) + ':'):<{lbl_w}}{RESET}" + (f"{GREEN}listening{RESET}" if udp_ok else f"{DIM}not listening{RESET}"),
    ]
    remote_hosting = bool(active_host is not None and not active_host["is_self"])
    if ts is not None:
        if ts.get("connected"):
            if ts.get("online") is False:
                ts_str = f"{YELLOW}Connected ({ts['ipv4']}, offline){RESET}"
            else:
                ts_str = f"{GREEN}Connected ({ts['ipv4']}){RESET}"
        else:
            ts_str = f"{YELLOW}{ts.get('backend_state')}{RESET}"
        ts_lbl = "Local Tailscale:" if remote_hosting else "Tailscale:"
        port_rows.append(f"  {DIM}{ts_lbl:<{lbl_w}}{RESET}{ts_str}")
    if playit_running is not None or playit_address is not None or ((cfg.get("providers") or {}).get("playit_address") if ts is not None else False):
        saved_pl = str(playit_address if playit_address is not None else ((cfg.get("providers") or {}).get("playit_address") or "")).strip()
        if playit_running is True:
            pl_str = f"{GREEN}Running ({saved_pl}){RESET}" if saved_pl else f"{GREEN}Running{RESET}"
        elif playit_running is False:
            pl_str = f"{DIM}Stopped ({saved_pl}){RESET}" if saved_pl else f"{DIM}Stopped{RESET}"
        else:
            pl_str = saved_pl or "Local agent"
        pl_lbl = "Local Playit:" if remote_hosting else "Playit.gg:"
        port_rows.extend(_kv_wrapped_rows(pl_lbl, str(pl_str), inner_width=inner, label_col=lbl_w))

    sections.append(port_rows)

    if cstate is not None:
        ok_cs, msg_cs, cs = cstate
        if ok_cs:
            sync_s = str(cs.get("sync_state") or "-")
            sync_col = GREEN if sync_s == "synced" else YELLOW
            c_rows = _kv_wrapped_rows(
                "Cloud Owner:",
                f"{cs.get('owner_name') or cs.get('owner_id') or '-'} (epoch {cs.get('epoch')})",
                inner_width=inner,
                label_col=lbl_w,
            )
            c_rows.append(f"  {DIM}{'Cloud State:':<{lbl_w}}{RESET}{cs.get('mc_state')} | {sync_col}{sync_s}{RESET}")
            pstart = cs.get("pending_start")
            if isinstance(pstart, dict) and pstart.get("node_id"):
                p_lbl = pstart.get("node_name") or pstart.get("node_id")
                p_det = pstart.get("detail") or pstart.get("phase") or "starting"
                c_rows.extend(_kv_wrapped_rows("Cloud Lease:", f"{p_lbl} ({p_det})", inner_width=inner, label_col=lbl_w, value_prefix=YELLOW, value_suffix=RESET))
        else:
            c_rows = _kv_wrapped_rows("Cloud Status:", f"UNREACHABLE ({msg_cs})", inner_width=inner, label_col=lbl_w, value_prefix=RED, value_suffix=RESET)
        cloud_err = str(own.get("last_cloud_sync_error") or "").strip()
        if cloud_err:
            c_rows.extend(_kv_wrapped_rows("Cloud Warning:", f"LAST SYNC FAILED ({cloud_err}) — run 'mcserver sync-push'", inner_width=inner, label_col=lbl_w, value_prefix=RED, value_suffix=RESET))
        sections.append(c_rows)
    elif str(own.get("last_cloud_sync_error") or "").strip():
        cloud_err = str(own.get("last_cloud_sync_error") or "").strip()
        sections.append(_kv_wrapped_rows("Cloud Warning:", f"LAST SYNC FAILED ({cloud_err}) — run 'mcserver sync-push'", inner_width=inner, label_col=lbl_w, value_prefix=RED, value_suffix=RESET))

    if peer_rows:
        p_rows: list[str] = []
        for pid, ok_p, msg_p, pdata in peer_rows:
            if ok_p:
                pr = pdata.get("runtime") or {}
                po = pdata.get("ownership") or {}
                op = pdata.get("active_operation") or {}
                op_state = str(op.get("state") or "idle").lower()
                p_mc = "running" if pr.get("running") else "stopped"
                ep_raw = str(pdata.get("_endpoint") or "")
                ep_host = ep_raw.rsplit(":", 1)[0] if ":" in ep_raw else ep_raw
                via = f" ({ep_host})" if ep_host else ""
                if op_state not in ("", "idle") and not pr.get("running"):
                    try:
                        el_s = int(op.get("elapsed_s") or 0)
                    except (TypeError, ValueError):
                        el_s = 0
                    el_str = f"{el_s // 60}m {el_s % 60}s" if el_s >= 60 else f"{el_s}s"
                    op_det = str(op.get("detail") or op_state)
                    badge_col = YELLOW
                    summary = f"SYNCING/STARTING ({op_det}, {el_str}){via} | owner={po.get('owner_id')} @ epoch {po.get('epoch')}"
                else:
                    badge_col = GREEN
                    summary = f"Agent ONLINE{via} | MC={p_mc} | owner={po.get('owner_id')} @ epoch {po.get('epoch')}"
                prefix_plain = f"  {ch['dot']} {pid}: "
                max_tail = max(20, inner - len(prefix_plain) - 2)
                chunks = _wrap_plain(summary, max_tail)
                p_rows.append(f"  {badge_col}{ch['dot']} {pid}:{RESET} {chunks[0]}")
                for extra in chunks[1:]:
                    p_rows.append(f"{' ' * len(prefix_plain)}{extra}")
            else:
                detail = str(msg_p or "")
                prefix_strip = f"Peer '{pid}' unreachable "
                if detail.startswith(prefix_strip):
                    detail = detail[len(prefix_strip):].strip("()")
                is_auth_err = "http 401" in detail.lower() or "http 403" in detail.lower()
                col = RED if is_auth_err else YELLOW
                tag = "AUTH ERROR" if is_auth_err else "OFFLINE"
                summary = f"{tag} ({detail})" if detail else tag
                p_rows.extend(_kv_wrapped_rows(f"{ch['skip']} {pid}:", summary, inner_width=inner, label_col=max(16, len(pid) + 5), value_prefix=col, value_suffix=RESET))
        sections.append(p_rows)

    print()
    for ln in box_lines("MCSERVER STATUS", [], width=w, sections=sections):
        print(ln)
    print()


def build_help_sections(*, allow_console: bool = True) -> list[tuple[str, list[tuple[str, str]]]]:
    """Return grouped `(section_title, [(command, description), ...])` entries for `mcserver help`."""
    lifecycle = [
        ("mcserver setup | wizard", "Interactive setup wizard (new cluster or friend join)"),
        ("mcserver on | start [--no-backup]", "Interactive start menu (optional skip pre-sync backup)"),
        ("mcserver on local [--no-backup]", "Start server locally on LAN / localhost only"),
        ("mcserver on crossplay [providers...]", "Start crossplay (tailscale, playit, azure, full)"),
        ("mcserver on public [--no-backup]", "Start with Playit.gg + Tailscale together"),
        ("mcserver pause [--force]", "Stop Minecraft only (15m auto-off; --force keeps services up)"),
        ("mcserver resume", "Resume paused Minecraft server with kept services"),
        ("mcserver off | shutdown | stop", "Gracefully stop Minecraft, backup prompt & cloud sync"),
        ("mcserver restart", "Restart Minecraft preserving active providers"),
        ("mcserver full restart", "Full stop + restart of Minecraft and providers"),
    ]
    monitor = [
        ("mcserver menu", "Open interactive PassMyWorld arrow-key launcher menu"),
        ("mcserver status [--watch]", "Show status (use --watch for live pause countdown)"),
    ]
    if allow_console:
        monitor.append(("mcserver console", "Open live Minecraft console in a new window"))
    monitor.append(("mcserver help", "Show this command reference"))

    sync_bkp = [
        ("mcserver backup [all]", "Create changes-only backup (or 'all' for full)"),
        ("mcserver restore [archive|index]", "Restore Full, Diff, or Delta backup safely"),
        ("mcserver handover", "Sync latest server state & take exclusive ownership"),
        ("mcserver sync-push", "Upload stopped local server delta to Cloud & mark synced"),
        ("mcserver cloud-cleanup [--keep N]", "Prune old unreferenced Azure blobs (--dry-run ok)"),
    ]
    cluster = [
        ("mcserver servers | profiles", "List all configured server profiles on this PC"),
        ("mcserver use <profile>", "Switch active server profile cleanly"),
        ("mcserver server-remove <profile>", "Remove a saved profile (keeps world files on disk)"),
        ("mcserver pair-init [--invite|--append]", "Generate invite token to add friends cleanly"),
        ("mcserver pair-join \"<token>\"", "Join an existing cluster with an invite token"),
        ("mcserver peers", "List all hosts and endpoints in this cluster"),
        ("mcserver peer-add --id <id> --ip <ip>", "Manually add or update a peer host entry"),
        ("mcserver peer-remove <node_id>", "Remove a peer host entry (no secret rotation)"),
        ("mcserver kick <node_id> [--force]", "Revoke peer access & rotate cluster secret"),
        ("mcserver rotate-secret", "Rotate shared cluster secret (invalidate leaked tokens)"),
        ("mcserver leave [--force-abandon]", "Leave this cluster cleanly and notify peers"),
        ("mcserver recover --confirm-peer-offline", "Break-glass ownership recovery when peer PC is dead"),
        ("mcserver domain [set <dom> <tok>|off]", "Configure constant DuckDNS subdomain for Tailscale joins"),
        ("mcserver agent [start|stop|status]", "Start, stop, or check background cluster agent daemon"),
        ("mcserver wake [status|on|off]", "Auto-start server when joining localhost:<port> in Minecraft"),
        ("mcserver idle [status|on|MIN|off]", "Auto-stop server after N empty minutes (default 5 min)"),
        ("mcserver update [--branch B] [--source S]", "Update passmyworld-cli safely (keeps worlds & configs)"),
        ("mcserver uninstall", "Safely uninstall passmyworld-cli (keeps worlds by default)"),
    ]
    return [
        ("SERVER LIFECYCLE", lifecycle),
        ("MONITORING & CONSOLE", monitor),
        ("BACKUPS & CLOUD SYNC", sync_bkp),
        ("MULTI-HOST CLUSTER & AGENT", cluster),
    ]


def print_help_box(os_label: str, *, allow_console: bool = True) -> None:
    """Render clean boxed command reference in live terminals, or aligned plain text otherwise."""
    groups = build_help_sections(allow_console=allow_console)
    title_text = f"MCServer CLI ({os_label}) — passmyworld-cli Multi-Host Manager"
    all_cmds = [cmd for _, items in groups for cmd, _ in items]
    max_cmd = max(len(c) for c in all_cmds)

    if not ui_is_live():
        try:
            cols = shutil.get_terminal_size((100, 24)).columns
        except Exception:
            cols = 100
        plain_w = max(24, cols)
        print(title_text)
        print()
        cmd_col = max_cmd + 2
        for sec_title, items in groups:
            print(sec_title)
            for cmd, desc in items:
                if 2 + cmd_col + len(desc) <= plain_w:
                    print(f"  {cmd:<{cmd_col}}{desc}")
                elif plain_w - 2 - cmd_col >= 22:
                    wrapped = _wrap_plain(desc, plain_w - 2 - cmd_col)
                    print(f"  {cmd:<{cmd_col}}{wrapped[0]}")
                    for cont in wrapped[1:]:
                        print(f"  {'':<{cmd_col}}{cont}")
                else:
                    print(f"  {cmd}")
                    for cont in _wrap_plain(desc, max(20, plain_w - 4)):
                        print(f"    {cont}")
            print()
        return

    w = _box_width(98)
    inner = w - 2
    cmd_col = min(max_cmd + 2, max(12, min(28, inner // 2)))
    desc_col = max(12, inner - 4 - cmd_col)

    sections: list[list[str]] = []
    for sec_title, items in groups:
        sec_rows = [f"  {BOLD}{sec_title}{RESET}"]
        for cmd, desc in items:
            wrapped_desc = _wrap_plain(desc, desc_col)
            if len(cmd) <= cmd_col - 2:
                sec_rows.append(f"  {CYAN}{cmd:<{cmd_col}}{RESET}{wrapped_desc[0]}")
            else:
                sec_rows.append(f"  {CYAN}{cmd}{RESET}")
                sec_rows.append(f"  {'':<{cmd_col}}{wrapped_desc[0]}")
            for cont in wrapped_desc[1:]:
                sec_rows.append(f"  {'':<{cmd_col}}{cont}")
        sections.append(sec_rows)

    print()
    for ln in box_lines(title_text, [], width=w, sections=sections):
        print(ln)
    print()
