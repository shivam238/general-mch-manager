from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

MANIFEST_VERSION = 1

SYNC_EXCLUDE_DIRS = {
    "backups",
    "client-pack",
    "logs",
    "crash-reports",
    "cache",
    ".fabric",
    ".paper",
    ".mc-sync-staging",
    ".mc-sync-rollback",
    ".mc-host-shared",
    ".git",
    "__pycache__",
}

SYNC_EXCLUDE_ANY_DEPTH_DIRS = {".git", "__pycache__"}

SYNC_EXCLUDE_FILES = {
    "start.sh",
    "start.bat",
    "run.sh",
    "run.bat",
    "session.lock",
    ".mc_project_key",
    ".remote_console.json",
    ".pmw-server.json",
    ".mc-runner.pid",
    ".mc-runner.log",
    ".mc-runner.lock",
}

SYNC_EXCLUDE_PREFIXES = (
    ".mc-backup-",
    ".mcserver-backup-",
    ".mcserver-restore-",
    ".mc-sync-",
    ".zip-restore-",
    ".copy-stage-",
    ".copy-bak-",
)


def _is_local_eula_false(path: Path) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    try:
        for ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if re.match(r"^\s*eula\s*=\s*false\s*(?:#.*)?$", ln, re.IGNORECASE):
                return True
    except OSError:
        return False
    return False


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def is_excluded_rel(rel_parts: tuple[str, ...], is_dir: bool = False) -> bool:
    if not rel_parts:
        return True
    for idx, part in enumerate(rel_parts):
        low = part.lower()
        for pref in SYNC_EXCLUDE_PREFIXES:
            if part.startswith(pref):
                return True
        if idx == 0 and (part in SYNC_EXCLUDE_DIRS or low in SYNC_EXCLUDE_DIRS):
            return True
        if idx < len(rel_parts) - 1 or is_dir:
            if part in SYNC_EXCLUDE_ANY_DEPTH_DIRS or low in SYNC_EXCLUDE_ANY_DEPTH_DIRS:
                return True
    if not is_dir:
        name = rel_parts[-1]
        if name in SYNC_EXCLUDE_FILES or name.lower() in SYNC_EXCLUDE_FILES:
            return True
    return False


_WIN_RESERVED_DEVICE_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)
_WIN_FORBIDDEN_CHARS = frozenset('<>:"\\|?*')


def _validate_windows_segment(seg: str, raw_label: str) -> None:
    if seg.endswith((" ", ".")):
        raise ValueError(f"Cross-platform incompatible path segment on Windows: {raw_label!r}")
    if any(ch in _WIN_FORBIDDEN_CHARS or ord(ch) < 32 for ch in seg):
        raise ValueError(f"Forbidden Windows character in path: {raw_label!r}")
    stem = seg.split(".", 1)[0].rstrip(" ").upper()
    if stem in _WIN_RESERVED_DEVICE_NAMES:
        raise ValueError(f"Reserved Windows device name in path: {raw_label!r}")


def validate_rel_posix(rel_posix: str) -> Path:
    raw = str(rel_posix if rel_posix is not None else "")
    if not raw or "\x00" in raw:
        raise ValueError(f"Unsafe relative path: {rel_posix!r}")
    if "\\" in raw:
        raise ValueError(f"Cross-platform incompatible backslash path rejected: {rel_posix!r}")
    if raw.startswith("/"):
        raise ValueError(f"Unsafe relative path: {rel_posix!r}")
    raw_parts = raw.split("/")
    if any(part in ("", ".", "..") for part in raw_parts):
        raise ValueError(f"Path traversal or empty segment rejected: {rel_posix!r}")
    if os.name == "nt":
        for seg in raw_parts:
            _validate_windows_segment(seg, rel_posix)
    p = Path(*raw_parts)
    if p.is_absolute():
        raise ValueError(f"Unsafe relative path: {rel_posix!r}")
    if is_excluded_rel(p.parts, is_dir=False):
        raise ValueError(f"Excluded path cannot be synced: {rel_posix!r}")
    return p


def _validate_dir_rel_posix(rel_posix: str) -> Path:
    raw = str(rel_posix if rel_posix is not None else "")
    if not raw or "\x00" in raw or raw.startswith("/"):
        raise ValueError(f"Unsafe relative directory path: {rel_posix!r}")
    if "\\" in raw:
        raise ValueError(f"Cross-platform incompatible backslash directory path rejected: {rel_posix!r}")
    raw_parts = raw.split("/")
    if any(part in ("", ".", "..") for part in raw_parts):
        raise ValueError(f"Path traversal rejected: {rel_posix!r}")
    if os.name == "nt":
        for seg in raw_parts:
            _validate_windows_segment(seg, rel_posix)
    p = Path(*raw_parts)
    if is_excluded_rel(p.parts, is_dir=True):
        raise ValueError(f"Excluded directory cannot be synced: {rel_posix!r}")
    return p


def _world_dir_names(root: Path) -> set[str]:
    level_name = "world"
    prop_path = root / "server.properties"
    if prop_path.is_file():
        try:
            for line in prop_path.read_text(encoding="utf-8", errors="replace").splitlines():
                if "=" in line and not line.strip().startswith("#"):
                    k, v = line.split("=", 1)
                    if k.strip() == "level-name" and v.strip():
                        level_name = v.strip()
                        break
        except OSError:
            pass
    return {level_name, f"{level_name}_nether", f"{level_name}_the_end", "world", "world_nether", "world_the_end"}


def _scan_persistent_stats(root: Path) -> tuple[list[tuple[str, str, int, int]], list[str]]:
    """Fast os.scandir traversal returning (full_path, rel_posix, size, mtime_ns) and sorted empty_dirs."""
    entries: list[tuple[str, str, int, int]] = []
    empty_dirs: list[str] = []
    world_names = _world_dir_names(root)
    seen_dirs: set[str] = {os.path.normcase(os.path.realpath(root))}
    stack: list[tuple[str, tuple[str, ...]]] = [(str(root), ())]

    while stack:
        cur_dir, rel_parts = stack.pop()
        subdirs: list[tuple[str, str, tuple[str, ...]]] = []
        cur_files: list[tuple[str, str, int, int]] = []
        with os.scandir(cur_dir) as it:
            for de in it:
                name = de.name
                child_parts = rel_parts + (name,)
                if de.is_symlink():
                    # Allow only top-level valid world-directory symlinks; fail closed on any other synced symlink.
                    if not rel_parts and name in world_names:
                        if not de.is_dir(follow_symlinks=True):
                            raise RuntimeError(f"World directory '{name}' is a broken symlink: {de.path}")
                        real_d = os.path.normcase(os.path.realpath(de.path))
                        if real_d not in seen_dirs:
                            seen_dirs.add(real_d)
                            subdirs.append((name, de.path, child_parts))
                        continue
                    if not is_excluded_rel(child_parts, is_dir=de.is_dir(follow_symlinks=True)):
                        raise RuntimeError(
                            f"Unsupported symlink in synced server path '{'/'.join(child_parts)}'. "
                            "Only top-level world directory symlinks are allowed."
                        )
                    continue
                try:
                    if de.is_dir(follow_symlinks=False):
                        if not is_excluded_rel(child_parts, is_dir=True):
                            real_d = os.path.normcase(os.path.realpath(de.path))
                            if real_d in seen_dirs:
                                continue
                            seen_dirs.add(real_d)
                            subdirs.append((name, de.path, child_parts))
                    elif de.is_file(follow_symlinks=False):
                        if not is_excluded_rel(child_parts, is_dir=False):
                            st = de.stat(follow_symlinks=False)
                            mtime_ns = int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1_000_000_000)))
                            cur_files.append((name, de.path, int(st.st_size), mtime_ns))
                except OSError as exc:
                    if is_excluded_rel(child_parts, is_dir=False) or is_excluded_rel(child_parts, is_dir=True):
                        continue
                    raise RuntimeError(f"Unreadable synced entry '{'/'.join(child_parts)}': {exc}") from exc

        subdirs.sort(key=lambda x: x[0])
        cur_files.sort(key=lambda x: x[0])
        if rel_parts and not subdirs and not cur_files:
            empty_dirs.append("/".join(rel_parts))

        prefix = ("/".join(rel_parts) + "/") if rel_parts else ""
        for name, full_path, sz, mtime_ns in cur_files:
            entries.append((full_path, f"{prefix}{name}", sz, mtime_ns))

        # Push in reverse sorted order so LIFO stack visits alphabetically
        for _, dir_path, child_parts in reversed(subdirs):
            stack.append((dir_path, child_parts))

    entries.sort(key=lambda x: x[1])
    return entries, sorted(empty_dirs)


def _scan_persistent_entries(root: Path) -> tuple[list[tuple[Path, str, int, int]], list[str]]:
    """Walk persistent server files and empty dirs, respecting all sync exclusions."""
    raw_entries, empty_dirs = _scan_persistent_stats(root)
    return [(Path(fp_str), rel_posix, sz, mtime_ns) for fp_str, rel_posix, sz, mtime_ns in raw_entries], empty_dirs


def manifest_stat_cache_path(cfg: dict[str, Any]) -> Path:
    return Path(cfg["backups_dir"]).expanduser().parent / ".mc-manifest-stat-cache.json"


def load_manifest_cache(cache_path: str | Path) -> dict[str, Any] | None:
    p = Path(cache_path).expanduser()
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("files"), dict):
            return data
    except Exception:
        pass
    return None


def save_manifest_cache(cache_path: str | Path, manifest: dict[str, Any]) -> None:
    p = Path(cache_path).expanduser()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(f".{p.name}.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:6]}.tmp")
    try:
        tmp.write_text(json.dumps(manifest, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp, p)
    except Exception:
        tmp.unlink(missing_ok=True)


def compute_local_stat_fingerprint(server_dir: str | Path) -> str:
    """Fast zero-read SHA-256 fingerprint over relative path, size, and mtime_ns."""
    root = Path(server_dir).expanduser().resolve()
    if not root.is_dir():
        return ""
    entries, empty_dirs = _scan_persistent_stats(root)
    h = hashlib.sha256()
    for _, rel_posix, sz, mtime_ns in entries:
        h.update(f"{rel_posix}|{sz}|{mtime_ns}\n".encode("utf-8"))
    for ed in empty_dirs:
        h.update(f"D|{ed}\n".encode("utf-8"))
    return h.hexdigest()


def has_local_stat_changes(
    server_dir: str | Path,
    cached_manifest: dict[str, Any] | None,
    *,
    expected_manifest_sha: str = "",
) -> bool:
    """Return True if local server_dir differs from cached_manifest (size/mtime/file set)."""
    if expected_manifest_sha and cached_manifest is not None:
        if str(cached_manifest.get("manifest_sha256") or "") != expected_manifest_sha:
            return True
    if cached_manifest is None or not isinstance(cached_manifest.get("files"), dict):
        return False

    root = Path(server_dir).expanduser().resolve()
    if not root.is_dir():
        return False

    entries, empty_dirs = _scan_persistent_stats(root)
    prev_files: dict[str, Any] = cached_manifest["files"]
    prev_dirs = sorted(str(d) for d in (cached_manifest.get("empty_dirs") or []))
    if empty_dirs != prev_dirs or len(entries) != len(prev_files):
        return True
    for _, rel_posix, sz, mtime_ns in entries:
        pm = prev_files.get(rel_posix)
        if not isinstance(pm, dict):
            return True
        if int(pm.get("size", -1)) != sz or int(pm.get("mtime_ns", -2)) != mtime_ns:
            return True
    return False


def record_applied_manifest_cache(
    server_dir: str | Path,
    cache_path: str | Path,
    applied_manifest: dict[str, Any],
) -> None:
    """Record local (size, mtime_ns) paired with verified SHA-256 digests from applied_manifest."""
    root = Path(server_dir).expanduser().resolve()
    if not root.is_dir() or not isinstance(applied_manifest, dict):
        return
    remote_files = applied_manifest.get("files") or {}
    entries, empty_dirs = _scan_persistent_entries(root)
    local_files: dict[str, dict[str, Any]] = {}
    for fp, rel_posix, sz, mtime_ns in entries:
        rm = remote_files.get(rel_posix)
        sha = str(rm.get("sha256") or "").lower() if (isinstance(rm, dict) and int(rm.get("size", -1)) == sz) else sha256_file(fp)
        local_files[rel_posix] = {"size": sz, "mtime_ns": mtime_ns, "sha256": sha}
    snapshot = {
        "version": MANIFEST_VERSION,
        "manifest_sha256": str(applied_manifest.get("manifest_sha256") or ""),
        "empty_dirs": empty_dirs,
        "files": local_files,
    }
    save_manifest_cache(cache_path, snapshot)


def _manifest_digest_content(files_map: dict[str, Any], empty_dirs: list[str]) -> str:
    """Deterministic manifest digest based strictly on file paths, sizes, hashes, and empty dirs (ignores mtime_ns)."""
    stripped = {
        rp: {
            "size": int(m["size"]),
            "sha256": str(m["sha256"]).lower(),
        }
        for rp, m in files_map.items()
        if isinstance(m, dict)
    }
    canonical = json.dumps(
        {"digest_version": 2, "files": stripped, "empty_dirs": sorted(empty_dirs)},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _manifest_digest_legacy(files_map: dict[str, Any], empty_dirs: list[str]) -> str:
    canonical = json.dumps(
        {"files": files_map, "empty_dirs": sorted(empty_dirs)},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def build_manifest(
    server_dir: str | Path,
    *,
    progress_cb: Callable[[int, str], None] | None = None,
    cached_manifest: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Scan server_dir and compute a deterministic SHA-256 manifest, reusing unchanged (size, mtime_ns) hashes."""
    root = Path(server_dir).expanduser().resolve()
    if not root.is_dir():
        raise RuntimeError(f"Server directory not found: {root}")

    entries, empty_dirs = _scan_persistent_entries(root)
    prev_files: dict[str, Any] = (cached_manifest.get("files") or {}) if isinstance(cached_manifest, dict) else {}

    files_map: dict[str, dict[str, Any]] = {}
    to_hash: list[tuple[int, Path, str, int, int]] = []
    total_bytes = 0
    total = len(entries)
    last_reported_pct = -1
    for idx, (fp, rel_posix, sz, mtime_ns) in enumerate(entries, 1):
        pm = prev_files.get(rel_posix)
        cached_sha = ""
        if isinstance(pm, dict) and int(pm.get("size", -1)) == sz and int(pm.get("mtime_ns", -2)) == mtime_ns:
            cand_sha = str(pm.get("sha256") or "").lower()
            if len(cand_sha) == 64:
                cached_sha = cand_sha
        if cached_sha:
            files_map[rel_posix] = {
                "size": sz,
                "sha256": cached_sha,
                "mtime_ns": mtime_ns,
            }
            if progress_cb is not None and (idx == total or idx % 500 == 0):
                pct = int((idx / max(1, total)) * 100)
                last_reported_pct = pct
                progress_cb(pct, f"Hashing server files ({idx}/{total})...")
        else:
            to_hash.append((idx, fp, rel_posix, sz, mtime_ns))
        total_bytes += sz

    if to_hash:
        if len(to_hash) == 1:
            idx, fp, rel_posix, sz, mtime_ns = to_hash[0]
            files_map[rel_posix] = {"size": sz, "sha256": sha256_file(fp), "mtime_ns": mtime_ns}
            if progress_cb is not None:
                progress_cb(100, f"Hashing server files ({total}/{total})...")
        else:
            import concurrent.futures
            workers = min(8, max(2, (os.cpu_count() or 4)), len(to_hash))
            done = total - len(to_hash)
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                futs = {
                    pool.submit(sha256_file, fp): (rel_posix, sz, mtime_ns)
                    for _, fp, rel_posix, sz, mtime_ns in to_hash
                }
                for fut in concurrent.futures.as_completed(futs):
                    rel_posix, sz, mtime_ns = futs[fut]
                    files_map[rel_posix] = {"size": sz, "sha256": fut.result(), "mtime_ns": mtime_ns}
                    done += 1
                    if progress_cb is not None:
                        pct = int((done / max(1, total)) * 100)
                        if done % 25 == 0 or pct != last_reported_pct or done == total:
                            last_reported_pct = pct
                            progress_cb(pct, f"Hashing server files ({done}/{total})...")

    # Preserve deterministic sorted key order matching entries
    files_map = {rel: files_map[rel] for _, rel, _, _ in entries}
    manifest_sha = _manifest_digest_content(files_map, empty_dirs)

    return {
        "version": MANIFEST_VERSION,
        "digest_version": 2,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_files": len(files_map),
        "total_bytes": total_bytes,
        "empty_dirs": empty_dirs,
        "files": files_map,
        "manifest_sha256": manifest_sha,
    }


def verify_manifest_digest(manifest: dict[str, Any]) -> bool:
    if not isinstance(manifest, dict):
        return False
    files_map = manifest.get("files")
    raw_empty = manifest.get("empty_dirs")
    if raw_empty is None:
        empty_dirs: list[str] = []
    elif isinstance(raw_empty, list) and all(isinstance(x, str) for x in raw_empty):
        empty_dirs = list(raw_empty)
    else:
        return False
    expected = str(manifest.get("manifest_sha256") or "")
    if not isinstance(files_map, dict) or not expected:
        return False
    for rp, meta in files_map.items():
        if not isinstance(rp, str) or not isinstance(meta, dict):
            return False
        sz_v = meta.get("size")
        sha_v = meta.get("sha256")
        if isinstance(sz_v, bool) or not isinstance(sha_v, str):
            return False
        try:
            if int(sz_v) < 0:
                return False
        except (TypeError, ValueError):
            return False
    try:
        dv_raw = manifest.get("digest_version")
        dv = 1 if dv_raw is None else int(dv_raw)
        if dv >= 2:
            return _manifest_digest_content(files_map, empty_dirs) == expected
        return (
            _manifest_digest_legacy(files_map, empty_dirs) == expected
            or _manifest_digest_content(files_map, empty_dirs) == expected
        )
    except (TypeError, ValueError, KeyError):
        return False


def compute_sync_plan(
    remote_manifest: dict[str, Any],
    local_server_dir: str | Path,
    *,
    cached_manifest: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compare remote manifest against local server_dir cleanly using optional stat cache + parallel SHA-256."""
    if not verify_manifest_digest(remote_manifest):
        raise ValueError("Remote sync manifest checksum is invalid or corrupted.")

    root = Path(local_server_dir).expanduser()
    root.mkdir(parents=True, exist_ok=True)
    remote_files: dict[str, dict[str, Any]] = remote_manifest.get("files") or {}
    cached_files: dict[str, Any] = (cached_manifest.get("files") or {}) if isinstance(cached_manifest, dict) else {}

    to_download: list[dict[str, Any]] = []
    unchanged: list[str] = []
    need_hash: list[tuple[str, Path, int, str]] = []
    download_bytes = 0

    for rel_posix, meta in sorted(remote_files.items()):
        rel_path = validate_rel_posix(rel_posix)
        dest = root / rel_path
        if rel_posix.lower() == "eula.txt" and _is_local_eula_false(dest):
            unchanged.append(rel_posix)
            continue
        expected_size = int(meta["size"])
        expected_sha = str(meta["sha256"]).lower()

        if dest.is_file() and not dest.is_symlink():
            try:
                st = dest.stat()
                if int(st.st_size) == expected_size:
                    pm = cached_files.get(rel_posix)
                    mtime_ns = int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1_000_000_000)))
                    if (
                        isinstance(pm, dict)
                        and int(pm.get("size", -1)) == expected_size
                        and int(pm.get("mtime_ns", -2)) == mtime_ns
                        and str(pm.get("sha256") or "").lower() == expected_sha
                    ):
                        unchanged.append(rel_posix)
                        continue
                    need_hash.append((rel_posix, dest, expected_size, expected_sha))
                    continue
            except OSError:
                pass
        to_download.append({
            "path": rel_posix,
            "size": expected_size,
            "sha256": expected_sha,
        })
        download_bytes += expected_size

    if len(need_hash) == 1:
        rel_posix, dest, expected_size, expected_sha = need_hash[0]
        matched = False
        try:
            matched = sha256_file(dest).lower() == expected_sha
        except OSError:
            matched = False
        if matched:
            unchanged.append(rel_posix)
        else:
            to_download.append({"path": rel_posix, "size": expected_size, "sha256": expected_sha})
            download_bytes += expected_size
    elif need_hash:
        import concurrent.futures

        def _check_one(item: tuple[str, Path, int, str]) -> tuple[str, int, str, bool]:
            rel_posix, dest, expected_size, expected_sha = item
            try:
                return rel_posix, expected_size, expected_sha, (sha256_file(dest).lower() == expected_sha)
            except OSError:
                return rel_posix, expected_size, expected_sha, False

        workers = min(8, max(2, (os.cpu_count() or 4)), len(need_hash))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            for rel_posix, expected_size, expected_sha, matched in pool.map(_check_one, need_hash):
                if matched:
                    unchanged.append(rel_posix)
                else:
                    to_download.append({"path": rel_posix, "size": expected_size, "sha256": expected_sha})
                    download_bytes += expected_size
        to_download.sort(key=lambda x: x["path"])
        unchanged.sort()

    local_entries, _ = _scan_persistent_stats(root)
    unchanged_set = set(unchanged)
    remote_by_lower: dict[str, list[str]] = {}
    for r_posix in remote_files:
        remote_by_lower.setdefault(r_posix.lower(), []).append(r_posix)

    to_delete: list[str] = []
    to_rename: list[dict[str, str]] = []
    for _, rel_posix, _, _ in local_entries:
        if rel_posix in remote_files:
            continue
        if rel_posix.lower() in ("run.sh", "run.bat"):
            continue
        renamed_to = ""
        local_fp = root / validate_rel_posix(rel_posix)
        for cand_remote in remote_by_lower.get(rel_posix.lower(), ()):
            if cand_remote in unchanged_set:
                try:
                    if os.path.samefile(local_fp, root / validate_rel_posix(cand_remote)):
                        renamed_to = cand_remote
                        break
                except OSError:
                    pass
        if renamed_to:
            to_rename.append({"from": rel_posix, "to": renamed_to})
        else:
            to_delete.append(rel_posix)

    return {
        "to_download": to_download,
        "download_bytes": download_bytes,
        "unchanged": unchanged,
        "to_delete": to_delete,
        "to_rename": to_rename,
        "empty_dirs": list(remote_manifest.get("empty_dirs") or []),
    }


def staging_dir_for(local_server_dir: str | Path, transfer_id: str) -> Path:
    safe_tid = "".join(c for c in str(transfer_id) if c.isalnum() or c in "-_")
    if not safe_tid:
        raise ValueError("Invalid transfer_id")
    return Path(local_server_dir).expanduser().resolve() / ".mc-sync-staging" / safe_tid


def rollback_dir_for(local_server_dir: str | Path, transfer_id: str) -> Path:
    safe_tid = "".join(c for c in str(transfer_id) if c.isalnum() or c in "-_")
    if not safe_tid:
        raise ValueError("Invalid transfer_id")
    return Path(local_server_dir).expanduser().resolve() / ".mc-sync-rollback" / safe_tid


def stage_has_verified_file(stage_root: Path, rel_posix: str, expected_size: int, expected_sha: str) -> bool:
    rel_path = validate_rel_posix(rel_posix)
    fp = stage_root / "files" / rel_path
    if not fp.is_file() or fp.is_symlink():
        return False
    try:
        return fp.stat().st_size == expected_size and sha256_file(fp).lower() == expected_sha.lower()
    except OSError:
        return False


def write_staged_file_from_stream(
    stage_root: Path,
    rel_posix: str,
    expected_size: int,
    expected_sha: str,
    chunk_iter,
) -> Path:
    """Stream bytes into a .part file in staging, verify size + SHA-256, then atomically rename."""
    rel_path = validate_rel_posix(rel_posix)
    final_path = stage_root / "files" / rel_path
    final_path.parent.mkdir(parents=True, exist_ok=True)
    part_path = final_path.with_name(final_path.name + ".part")

    h = hashlib.sha256()
    written = 0
    try:
        with open(part_path, "wb") as fh:
            for chunk in chunk_iter:
                if not chunk:
                    continue
                fh.write(chunk)
                h.update(chunk)
                written += len(chunk)
                if written > expected_size:
                    raise RuntimeError(
                        f"Incomplete/oversized transfer for {rel_posix}: exceeded expected {expected_size} bytes"
                    )
            fh.flush()
            os.fsync(fh.fileno())
    except Exception:
        part_path.unlink(missing_ok=True)
        raise

    if written != expected_size:
        part_path.unlink(missing_ok=True)
        raise RuntimeError(
            f"Incomplete transfer for {rel_posix}: got {written} bytes, expected {expected_size}"
        )

    actual_sha = h.hexdigest().lower()
    if actual_sha != expected_sha.lower():
        part_path.unlink(missing_ok=True)
        raise RuntimeError(
            f"Corrupted transfer for {rel_posix}: SHA-256 mismatch ({actual_sha} != {expected_sha})"
        )

    os.replace(part_path, final_path)
    return final_path


SYNC_JOURNAL_FILENAME = ".apply-journal.json"


def _rollback_sync_paths(
    root: Path,
    rollback_root: Path,
    remove_rel_paths: list[Path],
    restore_rel_paths: list[Path],
    rename_pairs: list[tuple[Path, Path]] | None = None,
) -> list[str]:
    rollback_errors: list[str] = []
    for fr_rel, to_rel in reversed(list(rename_pairs or [])):
        orig = root / fr_rel
        dst = root / to_rel
        hop = rollback_root / ".rename_hop" / fr_rel
        try:
            def _prune_empty_dst_parents(_dst: Path = dst) -> None:
                dst_parent = _dst.parent
                while dst_parent != root and dst_parent.is_dir():
                    try:
                        if any(dst_parent.iterdir()):
                            break
                        dst_parent.rmdir()
                        dst_parent = dst_parent.parent
                    except OSError:
                        break

            if hop.exists() and not hop.is_symlink():
                _prune_empty_dst_parents()
                orig.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(hop), str(orig))
            elif dst.exists() and not dst.is_symlink():
                same = False
                if orig.exists():
                    try:
                        same = os.path.samefile(dst, orig)
                    except OSError:
                        same = False
                if not orig.exists() or same:
                    hop.parent.mkdir(parents=True, exist_ok=True)
                    shutil.move(str(dst), str(hop))
                    # Prune now-empty renamed-case parent dirs before recreating orig.parent so NTFS adopts original casing.
                    _prune_empty_dst_parents()
                    orig.parent.mkdir(parents=True, exist_ok=True)
                    shutil.move(str(hop), str(orig))
        except Exception as rn_err:
            rollback_errors.append(f"revert rename {to_rel.as_posix()} -> {fr_rel.as_posix()}: {rn_err}")
    for rel_p in remove_rel_paths:
        target = root / rel_p
        try:
            if target.is_file() and not target.is_symlink():
                target.unlink()
        except OSError as rm_err:
            rollback_errors.append(f"remove partial {rel_p.as_posix()}: {rm_err}")
    for rel_p in restore_rel_paths:
        rb_src = rollback_root / rel_p
        dest = root / rel_p
        if rb_src.exists():
            dest.parent.mkdir(parents=True, exist_ok=True)
            try:
                if dest.is_dir() and not dest.is_symlink():
                    # Remove nested empty dirs created by step 3b/4 bottom-up before restoring a file at `dest`.
                    for cur_d, _, _ in os.walk(dest, topdown=False, followlinks=False):
                        dp = Path(cur_d)
                        if not dp.is_symlink() and dp.is_dir() and not any(dp.iterdir()):
                            dp.rmdir()
                if dest.is_dir() and not dest.is_symlink():
                    raise OSError(f"Cannot restore file over non-empty directory '{rel_p.as_posix()}'")
                try:
                    shutil.move(str(rb_src), str(dest))
                except FileExistsError:
                    if dest.is_file() or dest.is_symlink():
                        dest.unlink()
                        shutil.move(str(rb_src), str(dest))
                    else:
                        raise
            except Exception as mv_err:
                rollback_errors.append(f"restore {rel_p.as_posix()}: {mv_err}")
    return rollback_errors


def _collect_rollback_rels(rb_dir: Path) -> list[Path]:
    restore_rels: list[Path] = []
    for cur_r, dirs, files in os.walk(rb_dir, topdown=True, followlinks=False):
        if Path(cur_r) == rb_dir:
            dirs[:] = [d for d in dirs if d != ".rename_hop"]
        for fn in files:
            if fn.startswith(SYNC_JOURNAL_FILENAME):
                continue
            restore_rels.append((Path(cur_r) / fn).relative_to(rb_dir))
    return restore_rels


def recover_incomplete_sync_rollbacks(local_server_dir: str | Path) -> tuple[bool, str]:
    """Recover any interrupted `apply_staged_sync` recorded by `.apply-journal.json` (e.g. power cut)."""
    root = Path(local_server_dir).expanduser().resolve()
    rb_base = root / ".mc-sync-rollback"
    if not rb_base.is_dir():
        return True, ""
    recovered = 0
    for rb_dir in sorted(rb_base.iterdir()):
        if not rb_dir.is_dir():
            continue
        journal_p = rb_dir / SYNC_JOURNAL_FILENAME
        if not journal_p.is_file():
            continue
        try:
            jdata = json.loads(journal_p.read_text(encoding="utf-8"))
        except Exception as exc:
            return False, f"Unreadable sync recovery journal {journal_p}: {exc}"
        if not isinstance(jdata, dict):
            return False, f"Invalid sync recovery journal {journal_p}"

        remove_rels: list[Path] = []
        for s in jdata.get("new_files") or []:
            try:
                remove_rels.append(validate_rel_posix(str(s)))
            except ValueError:
                pass
        restore_rels = _collect_rollback_rels(rb_dir)
        rename_pairs: list[tuple[Path, Path]] = []
        for rn in jdata.get("renames") or []:
            if isinstance(rn, dict):
                try:
                    rename_pairs.append((validate_rel_posix(str(rn.get("from") or "")), validate_rel_posix(str(rn.get("to") or ""))))
                except ValueError:
                    pass
        errs = _rollback_sync_paths(root, rb_dir, remove_rels, restore_rels, rename_pairs=rename_pairs)
        if errs:
            return False, f"Incomplete recovery from {rb_dir}: {'; '.join(errs[:3])}"
        journal_p.unlink(missing_ok=True)
        shutil.rmtree(rb_dir, ignore_errors=True)
        recovered += 1
    if recovered:
        return True, f"Recovered {recovered} interrupted sync transaction(s) cleanly."
    return True, ""


def apply_staged_sync(
    local_server_dir: str | Path,
    transfer_id: str,
    remote_manifest: dict[str, Any],
    plan: dict[str, Any],
    progress_cb: Callable[[int, str], None] | None = None,
) -> tuple[bool, str]:
    """Atomically apply verified staged files into local_server_dir with full rollback on error."""
    if not verify_manifest_digest(remote_manifest):
        return False, "Manifest verification failed before apply."

    ok_rec, msg_rec = recover_incomplete_sync_rollbacks(local_server_dir)
    if not ok_rec:
        return False, msg_rec
    recovered_prior = bool(msg_rec)

    def _emit(pct: int, msg: str) -> None:
        if progress_cb is not None:
            progress_cb(pct, msg)

    root = Path(local_server_dir).expanduser().resolve()
    stage_root = staging_dir_for(root, transfer_id)
    rollback_root = rollback_dir_for(root, transfer_id)
    files_stage = stage_root / "files"
    remote_files: dict[str, dict[str, Any]] = remote_manifest.get("files") or {}

    to_dl_raw = [
        item for item in (plan.get("to_download") or [])
        if not (str(item.get("path") or "").lower() == "eula.txt" and _is_local_eula_false(root / validate_rel_posix(str(item["path"]))))
    ]
    seen_dl: set[str] = set()
    to_dl: list[dict[str, Any]] = []
    for item in to_dl_raw:
        rp_str = str(item.get("path") or "")
        if rp_str in seen_dl:
            continue
        seen_dl.add(rp_str)
        rm_meta = remote_files.get(rp_str)
        if not isinstance(rm_meta, dict):
            return False, f"Sync plan references file absent from validated remote manifest: {rp_str}"
        if int(rm_meta.get("size", -1)) != int(item.get("size", -2)) or str(rm_meta.get("sha256") or "").lower() != str(item.get("sha256") or "").lower():
            return False, f"Sync plan metadata mismatch against remote manifest: {rp_str}"
        to_dl.append(item)
    world_names_apply = _world_dir_names(root)

    def _assert_safe_target(base: Path, rel_p: Path, *, allow_world_dir_symlink: bool = False) -> None:
        cur = base
        for idx, part in enumerate(rel_p.parts):
            cur = cur / part
            is_leaf = (idx == len(rel_p.parts) - 1)
            if cur.is_symlink():
                if not is_leaf and allow_world_dir_symlink and idx == 0 and part in world_names_apply:
                    continue
                raise ValueError(f"Unsafe symlink in sync path: {rel_p.as_posix()}")
    _emit(5, f"Checking {len(to_dl)} staged file(s)...")
    # 1. Pre-flight check: verify every file in plan['to_download'] is staged and valid
    if len(to_dl) > 1:
        import concurrent.futures

        def _check_staged(item: dict[str, Any]) -> str | None:
            rp = item["path"]
            if not stage_has_verified_file(stage_root, rp, int(item["size"]), str(item["sha256"])):
                return rp
            return None

        workers = min(8, max(2, (os.cpu_count() or 4)), len(to_dl))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            for bad_rel in pool.map(_check_staged, to_dl):
                if bad_rel is not None:
                    return False, f"Staged file missing or corrupt before apply: {bad_rel}"
    else:
        for item in to_dl:
            rel_posix = item["path"]
            if not stage_has_verified_file(stage_root, rel_posix, int(item["size"]), str(item["sha256"])):
                return False, f"Staged file missing or corrupt before apply: {rel_posix}"

    # 1b. If we just rolled back an interrupted prior sync, verify every planned unchanged file
    # still matches the remote manifest (catches stale plans computed against the half-swapped tree,
    # while allowing legitimate retries whose plan matches the recovered pre-crash state).
    if recovered_prior:
        planned_dl_set = {str(item["path"]) for item in to_dl}
        planned_ren_dst_set = {
            str(rn["to"]) for rn in (plan.get("to_rename") or [])
            if isinstance(rn, dict) and rn.get("to")
        }
        for rel_posix, meta in remote_files.items():
            if rel_posix in planned_dl_set or rel_posix in planned_ren_dst_set:
                continue
            try:
                rel_p = validate_rel_posix(rel_posix)
            except ValueError:
                return False, f"{msg_rec} Retry sync so the file plan matches the recovered directory."
            fp = root / rel_p
            if rel_posix.lower() == "eula.txt" and _is_local_eula_false(fp):
                continue
            if fp.is_symlink() or not fp.is_file() or fp.stat().st_size != int(meta["size"]) or sha256_file(fp).lower() != str(meta["sha256"]).lower():
                return False, f"{msg_rec} Retry sync so the file plan matches the recovered directory."

    if rollback_root.exists():
        if any(rollback_root.iterdir()):
            rollback_root = rollback_root.parent / f"{rollback_root.name}-{int(time.time() * 1000)}"
        else:
            shutil.rmtree(rollback_root, ignore_errors=True)
    rollback_root.mkdir(parents=True, exist_ok=True)
    journal_path = rollback_root / SYNC_JOURNAL_FILENAME

    new_rels: list[Path] = []
    rename_pairs: list[tuple[Path, Path]] = []

    try:
        _emit(20, f"Applying {len(to_dl)} file update(s)...")
        affected_rels = [validate_rel_posix(item["path"]) for item in to_dl]
        delete_rels_raw = list(dict.fromkeys(str(p) for p in (plan.get("to_delete") or [])))
        for dp_s in delete_rels_raw:
            if dp_s in remote_files:
                raise ValueError(f"Refused to delete file present in remote manifest: {dp_s}")
        delete_rels = [validate_rel_posix(p) for p in delete_rels_raw]
        rename_pairs = [
            (validate_rel_posix(str(rn["from"])), validate_rel_posix(str(rn["to"])))
            for rn in (plan.get("to_rename") or [])
            if isinstance(rn, dict) and rn.get("from") and rn.get("to")
        ]
        for _fr_r, _to_r in rename_pairs:
            if _to_r.as_posix() not in remote_files:
                raise ValueError(f"Rename target absent from remote manifest: {_to_r.as_posix()}")
            _assert_safe_target(root, _fr_r, allow_world_dir_symlink=True)
            _assert_safe_target(root, _to_r, allow_world_dir_symlink=True)
        for rp_chk in affected_rels:
            _assert_safe_target(root, rp_chk, allow_world_dir_symlink=True)
            _assert_safe_target(files_stage, rp_chk, allow_world_dir_symlink=False)
        for dp_chk in delete_rels:
            _assert_safe_target(root, dp_chk, allow_world_dir_symlink=True)

        # Only files that did not exist before sync should be unlinked if rollback triggers.
        new_rels = [r for r in affected_rels if not (root / r).is_file()]

        # Write recovery journal before mutating server_dir so a crash/power cut can roll back safely.
        journal_tmp = rollback_root / f"{SYNC_JOURNAL_FILENAME}.tmp"
        with open(journal_tmp, "w", encoding="utf-8") as jfh:
            jfh.write(json.dumps({
                "transfer_id": transfer_id,
                "new_files": [r.as_posix() for r in new_rels],
                "to_delete": [str(p) for p in (plan.get("to_delete") or [])],
                "renames": [{"from": fr.as_posix(), "to": to.as_posix()} for fr, to in rename_pairs],
            }, separators=(",", ":")))
            jfh.flush()
            os.fsync(jfh.fileno())
        os.replace(journal_tmp, journal_path)

        # 2. Move overwritten & deleted files to rollback dir
        for rel_p in affected_rels + delete_rels:
            dest = root / rel_p
            if dest.exists() and not dest.is_symlink():
                rb_dest = rollback_root / rel_p
                rb_dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(dest), str(rb_dest))

        # 3a. Hop case-only renames out & prune old-cased empty folders BEFORE placing downloaded/renamed files
        # so mixed case-rename + new files in the same folder adopt the new directory casing on NTFS.
        hopped_renames: list[tuple[Path, Path]] = []
        for fr_rel, to_rel in rename_pairs:
            src_r = root / fr_rel
            if src_r.exists() and not src_r.is_symlink():
                hop_r = rollback_root / ".rename_hop" / fr_rel
                hop_r.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(src_r), str(hop_r))
                hopped_renames.append((hop_r, root / to_rel))
        for fr_rel, _ in rename_pairs:
            parent_r = (root / fr_rel).parent
            while parent_r != root and parent_r.is_dir() and not parent_r.is_symlink():
                try:
                    if any(parent_r.iterdir()):
                        break
                    parent_r.rmdir()
                    parent_r = parent_r.parent
                except OSError:
                    break

        # 3b. Move staged files & finish case-only renames into destination
        for item in to_dl:
            rel_p = validate_rel_posix(item["path"])
            src = files_stage / rel_p
            dest = root / rel_p
            if src.is_symlink() or dest.is_symlink() or dest.is_dir():
                raise ValueError(f"Unsafe staged or destination entry during sync apply: {rel_p.as_posix()}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src), str(dest))
        for hop_r, dst_r in hopped_renames:
            dst_r.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(hop_r), str(dst_r))

        # 4. Create empty persistent directories from manifest
        remote_empty_dirs = list(remote_manifest.get("empty_dirs") or [])
        keep_dir_set: set[str] = set()
        for rf_posix in remote_files:
            rf_parts = rf_posix.split("/")
            for depth in range(1, len(rf_parts)):
                keep_dir_set.add("/".join(rf_parts[:depth]))
        for ed in remote_empty_dirs:
            try:
                ed_p = _validate_dir_rel_posix(str(ed))
            except ValueError:
                continue
            (root / ed_p).mkdir(parents=True, exist_ok=True)
            ed_parts = ed_p.parts
            for depth in range(1, len(ed_parts) + 1):
                keep_dir_set.add("/".join(ed_parts[:depth]))

        # 5. Clean up empty dirs left behind after deletions OR pre-existing stale empty dirs not on source
        for rel_p in delete_rels:
            parent = (root / rel_p).parent
            while parent != root and parent.is_dir() and not parent.is_symlink():
                try:
                    rel_parent = parent.relative_to(root).as_posix()
                    if rel_parent in keep_dir_set or any(parent.iterdir()):
                        break
                    parent.rmdir()
                    parent = parent.parent
                except OSError:
                    break
        _, cur_empty_dirs = _scan_persistent_stats(root)
        for cur_ed in sorted(cur_empty_dirs, key=lambda s: len(s.split("/")), reverse=True):
            if cur_ed in keep_dir_set:
                continue
            try:
                cur_p = root / _validate_dir_rel_posix(cur_ed)
            except ValueError:
                continue
            while cur_p != root and cur_p.is_dir() and not cur_p.is_symlink():
                try:
                    rel_cur = cur_p.relative_to(root).as_posix()
                    if rel_cur in keep_dir_set or any(cur_p.iterdir()):
                        break
                    cur_p.rmdir()
                    cur_p = cur_p.parent
                except OSError:
                    break

        # 6. Post-apply verification: full SHA-256 on applied updates + presence/size check on untouched files
        applied_set = {str(item["path"]) for item in to_dl}
        preserved_eula_false = {
            rp for rp in remote_files
            if rp.lower() == "eula.txt" and rp not in applied_set and _is_local_eula_false(root / validate_rel_posix(rp))
        }
        to_hash_verify: list[tuple[str, Path, int, str]] = []
        total_verify = max(1, len(remote_files))
        last_verify_pct = -1
        checked_stat = 0
        for rel_posix, meta in remote_files.items():
            if rel_posix in preserved_eula_false:
                checked_stat += 1
                continue
            rel_p = validate_rel_posix(rel_posix)
            fp = root / rel_p
            exp_sz = int(meta["size"])
            if not fp.is_file():
                raise RuntimeError(f"Post-apply verification failed: missing {rel_posix}")
            if fp.stat().st_size != exp_sz:
                raise RuntimeError(f"Post-apply verification failed: size mismatch {rel_posix}")
            if rel_posix in applied_set:
                to_hash_verify.append((rel_posix, fp, exp_sz, str(meta["sha256"]).lower()))
            else:
                checked_stat += 1

        if len(to_hash_verify) > 1:
            import concurrent.futures

            def _verify_applied(item: tuple[str, Path, int, str]) -> str | None:
                rp, fp, _sz, exp_sha = item
                if sha256_file(fp).lower() != exp_sha:
                    return rp
                return None

            workers = min(8, max(2, (os.cpu_count() or 4)), len(to_hash_verify))
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                for idx_h, bad_rp in enumerate(pool.map(_verify_applied, to_hash_verify), 1):
                    if bad_rp is not None:
                        raise RuntimeError(f"Post-apply verification failed: SHA-256 mismatch {bad_rp}")
                    done_v = checked_stat + idx_h
                    pct = 35 + int((done_v / total_verify) * 63)
                    if pct != last_verify_pct or done_v == len(remote_files):
                        last_verify_pct = pct
                        _emit(pct, f"Verifying {done_v}/{len(remote_files)} files...")
        else:
            for idx_h, (rp, fp, _sz, exp_sha) in enumerate(to_hash_verify, 1):
                if sha256_file(fp).lower() != exp_sha:
                    raise RuntimeError(f"Post-apply verification failed: SHA-256 mismatch {rp}")
                done_v = checked_stat + idx_h
                pct = 35 + int((done_v / total_verify) * 63)
                _emit(pct, f"Verifying {done_v}/{len(remote_files)} files...")

        _emit(100, "Sync applied and verified.")

        # Clean up staging, journal & rollback only after full verification
        journal_path.unlink(missing_ok=True)
        shutil.rmtree(stage_root, ignore_errors=True)
        shutil.rmtree(rollback_root, ignore_errors=True)
        return True, f"Applied and verified {len(remote_files)} files ({len(plan['to_download'])} updated, {len(plan['unchanged'])} unchanged, {len(plan['to_delete'])} removed)."

    except BaseException as e:
        # Roll back to pre-apply state (even on KeyboardInterrupt); derive originals from disk so a
        # signal between a move and list bookkeeping can never lose a backed-up file.
        restore_rels = _collect_rollback_rels(rollback_root)
        rollback_errors = _rollback_sync_paths(root, rollback_root, new_rels, restore_rels, rename_pairs=rename_pairs)
        if not rollback_errors:
            journal_path.unlink(missing_ok=True)
            shutil.rmtree(rollback_root, ignore_errors=True)
        if not isinstance(e, Exception):
            raise
        if rollback_errors:
            return (
                False,
                f"Sync apply failed and rollback was INCOMPLETE ({'; '.join(rollback_errors[:3])}). "
                f"Original files preserved at: {rollback_root} (Error: {e})",
            )
        return False, f"Sync apply failed and rolled back safely: {e}"
