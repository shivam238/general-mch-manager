from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Dict, List, Optional


TAR_BACKUP_PREFIX = "minecraft-server-"
DIFF_BACKUP_PREFIX = "diff-backup-"
DELTA_BACKUP_PREFIX = "pre-sync-delta-"
BACKUP_MANIFEST_NAME = ".mc-backup-manifest.json"
DIFF_MANIFEST_NAME = ".mc-diff-manifest.json"
DELTA_MANIFEST_NAME = ".mc-delta-manifest.json"
TAR_BACKUP_SUFFIX = ".tar.gz"
TAR_EXCLUDE_TOP = {"cache", "logs", "libraries", "versions", ".paper", ".fabric", "crash-reports", "backups", ".pmw-server.json"}
TAR_EXCLUDE_PREFIXES = (
    ".mc-sync-staging",
    ".mc-sync-rollback",
    ".mc-backup-",
    ".mcserver-backup-",
    ".mcserver-restore-",
    ".mc-host-shared",
    ".zip-restore-",
    ".copy-stage-",
    ".copy-bak-",
)
BACKUP_METADATA_FILES = {BACKUP_MANIFEST_NAME, DIFF_MANIFEST_NAME, DELTA_MANIFEST_NAME}

DEFAULT_MAX_ARCHIVE_FILES = 100_000
DEFAULT_MAX_ARCHIVE_FILE_BYTES = 8 * 1024 * 1024 * 1024
DEFAULT_MAX_ARCHIVE_TOTAL_BYTES = 32 * 1024 * 1024 * 1024
DEFAULT_MAX_ARCHIVE_RATIO = 200.0
_RATIO_CHECK_MIN_BYTES = 10 * 1024 * 1024
_EXTRACT_CHUNK_BYTES = 1024 * 1024


def _env_pos_int(name: str, default: int) -> int:
    raw = str(os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        return val if val >= 1 else default
    except ValueError:
        return default


def _env_pos_float(name: str, default: float) -> float:
    raw = str(os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        val = float(raw)
        return val if (val == val and val >= 1.0 and val != float("inf")) else default
    except ValueError:
        return default


def _get_archive_limits() -> dict[str, Any]:
    return {
        "max_files": _env_pos_int("PMW_MAX_ARCHIVE_FILES", DEFAULT_MAX_ARCHIVE_FILES),
        "max_file_bytes": _env_pos_int("PMW_MAX_ARCHIVE_FILE_BYTES", DEFAULT_MAX_ARCHIVE_FILE_BYTES),
        "max_total_bytes": _env_pos_int("PMW_MAX_ARCHIVE_TOTAL_BYTES", DEFAULT_MAX_ARCHIVE_TOTAL_BYTES),
        "max_ratio": _env_pos_float("PMW_MAX_ARCHIVE_RATIO", DEFAULT_MAX_ARCHIVE_RATIO),
        "ratio_min_bytes": _env_pos_int("PMW_RATIO_CHECK_MIN_BYTES", _RATIO_CHECK_MIN_BYTES),
    }


def _check_ratio_limit(total_bytes: int, archive_size: int, limits: dict[str, Any], label: str) -> None:
    if archive_size > 0 and total_bytes >= limits["ratio_min_bytes"]:
        ratio = total_bytes / float(archive_size)
        if ratio > limits["max_ratio"]:
            raise ValueError(
                f"Archive decompression ratio limit exceeded in {label} "
                f"({ratio:.1f}x > {limits['max_ratio']:.1f}x)"
            )


def _safe_extract_tar_members(
    tf: tarfile.TarFile,
    stage_dir: Path,
    members: list[tarfile.TarInfo],
    *,
    archive_size: int,
) -> None:
    limits = _get_archive_limits()
    if len(members) > limits["max_files"]:
        raise ValueError(f"Archive exceeds maximum entry count ({len(members)} > {limits['max_files']})")
    stage_root = stage_dir.resolve()
    stage_root.mkdir(parents=True, exist_ok=True)
    header_total = 0
    for member in members:
        if member.size < 0:
            raise ValueError(f"Negative file size in archive member: {member.name}")
        if member.size > limits["max_file_bytes"]:
            raise ValueError(f"Archive member exceeds max single-file size: {member.name} ({member.size} bytes)")
        header_total += member.size
        if header_total > limits["max_total_bytes"]:
            raise ValueError(f"Archive exceeds max total extracted size ({header_total} > {limits['max_total_bytes']})")
    _check_ratio_limit(header_total, archive_size, limits, "tar")

    written_total = 0
    for member in members:
        rel_clean = str(member.name)
        while rel_clean.startswith("./"):
            rel_clean = rel_clean[2:]
        if not rel_clean or rel_clean == ".":
            continue
        dest = (stage_root / rel_clean).resolve()
        if dest != stage_root and stage_root not in dest.parents:
            raise ValueError(f"Unsafe extracted target path: {member.name}")
        if member.isdir():
            dest.mkdir(parents=True, exist_ok=True)
            continue
        if not member.isreg():
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        src_fh = tf.extractfile(member)
        if src_fh is None:
            continue
        file_written = 0
        with src_fh, open(dest, "wb") as out_fh:
            while True:
                chunk = src_fh.read(_EXTRACT_CHUNK_BYTES)
                if not chunk:
                    break
                file_written += len(chunk)
                written_total += len(chunk)
                if file_written > limits["max_file_bytes"]:
                    raise ValueError(f"Extracted file exceeded max single-file quota: {member.name}")
                if written_total > limits["max_total_bytes"]:
                    raise ValueError(f"Extracted archive exceeded max total quota ({limits['max_total_bytes']} bytes)")
                _check_ratio_limit(written_total, archive_size, limits, "tar")
                out_fh.write(chunk)


def _safe_extract_zip_members(
    zf: zipfile.ZipFile,
    stage_dir: Path,
    infos: list[zipfile.ZipInfo],
    *,
    archive_size: int,
) -> None:
    limits = _get_archive_limits()
    if len(infos) > limits["max_files"]:
        raise ValueError(f"ZIP archive exceeds maximum entry count ({len(infos)} > {limits['max_files']})")
    stage_root = stage_dir.resolve()
    stage_root.mkdir(parents=True, exist_ok=True)
    header_total = 0
    for info in infos:
        if info.file_size < 0:
            raise ValueError(f"Negative file size in ZIP member: {info.filename}")
        if info.file_size > limits["max_file_bytes"]:
            raise ValueError(f"ZIP member exceeds max single-file size: {info.filename} ({info.file_size} bytes)")
        header_total += info.file_size
        if header_total > limits["max_total_bytes"]:
            raise ValueError(f"ZIP archive exceeds max total extracted size ({header_total} > {limits['max_total_bytes']})")
    _check_ratio_limit(header_total, archive_size, limits, "zip")

    written_total = 0
    for info in infos:
        raw_name = str(info.filename or "")
        if not raw_name or "\x00" in raw_name or raw_name.startswith("/") or "\\" in raw_name or ":" in raw_name:
            raise ValueError(f"Unsafe ZIP member path: {info.filename}")
        parts_chk = raw_name.split("/")
        if any(seg == ".." for seg in parts_chk):
            raise ValueError(f"ZIP path traversal rejected: {info.filename}")
        if ((info.external_attr >> 16) & 0o170000) == 0o120000:
            raise ValueError(f"Refusing symlink inside ZIP archive: {info.filename}")
        dest = (stage_root / raw_name).resolve()
        if dest != stage_root and stage_root not in dest.parents:
            raise ValueError(f"Unsafe ZIP target path: {info.filename}")
        if info.is_dir():
            dest.mkdir(parents=True, exist_ok=True)
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        file_written = 0
        with zf.open(info, "r") as src_fh, open(dest, "wb") as out_fh:
            while True:
                chunk = src_fh.read(_EXTRACT_CHUNK_BYTES)
                if not chunk:
                    break
                file_written += len(chunk)
                written_total += len(chunk)
                if file_written > limits["max_file_bytes"]:
                    raise ValueError(f"Extracted ZIP file exceeded max single-file quota: {info.filename}")
                if written_total > limits["max_total_bytes"]:
                    raise ValueError(f"Extracted ZIP archive exceeded max total quota ({limits['max_total_bytes']} bytes)")
                _check_ratio_limit(written_total, archive_size, limits, "zip")
                out_fh.write(chunk)


def _safe_level_name(raw_name: str) -> str:
    cand = str(raw_name or "").strip()
    if not cand or cand in (".", "..") or "/" in cand or "\\" in cand or "\x00" in cand or ":" in cand:
        return "world"
    return cand


def _world_dir_names_for_server(root: Path) -> set[str]:
    level_name = "world"
    prop_path = root / "server.properties"
    if prop_path.is_file():
        try:
            for line in prop_path.read_text(encoding="utf-8", errors="replace").splitlines():
                if "=" in line and not line.strip().startswith("#"):
                    k, v = line.split("=", 1)
                    if k.strip() == "level-name" and v.strip():
                        level_name = _safe_level_name(v.strip())
                        break
        except OSError:
            pass
    return {level_name, f"{level_name}_nether", f"{level_name}_the_end", "world", "world_nether", "world_the_end"}


def _resolve_delta_target(server_path: Path, rel_p: Path, *, world_names: set[str]) -> Path:
    """Resolve rel_p under server_path, allowing top-level world directory symlinks cleanly."""
    cur = server_path
    allowed_root = server_path
    parts = rel_p.parts
    for idx, part in enumerate(parts):
        cur = cur / part
        if idx < len(parts) - 1:
            if cur.is_symlink():
                if idx == 0 and part in world_names and cur.is_dir():
                    allowed_root = cur.resolve()
                else:
                    raise ValueError(f"Unsafe symlink traversal in path: {rel_p.as_posix()}")
        else:
            if cur.is_symlink():
                raise ValueError(f"Unsafe symlink target in path: {rel_p.as_posix()}")
    resolved = cur.resolve()
    if resolved != allowed_root and allowed_root not in resolved.parents:
        raise ValueError(f"Unsafe target path outside server_dir: {rel_p.as_posix()}")
    return cur


def _strip_dot_slash(rel_posix: str) -> str:
    norm = str(rel_posix)
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


_WIN_RESERVED_DEVICE_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)
_WIN_FORBIDDEN_CHARS = frozenset('<>:"\\|?*')


def _validate_rel_posix(rel_posix: str) -> Path:
    norm = _strip_dot_slash(rel_posix)
    if not norm or norm == "." or "\x00" in norm or norm.startswith("/") or "\\" in norm:
        raise ValueError(f"Unsafe relative path: {rel_posix}")
    raw_parts = norm.split("/")
    if any(seg in ("", ".", "..") for seg in raw_parts):
        raise ValueError(f"Unsafe path traversal: {rel_posix}")
    p = PurePosixPath(*raw_parts)
    if p.is_absolute() or ".." in p.parts:
        raise ValueError(f"Unsafe path traversal: {rel_posix}")
    if os.name == "nt":
        for seg in p.parts:
            if seg.endswith((" ", ".")) or any(ch in _WIN_FORBIDDEN_CHARS or ord(ch) < 32 for ch in seg):
                raise ValueError(f"Cross-platform incompatible path on Windows: {rel_posix}")
            if seg.split(".", 1)[0].rstrip(" ").upper() in _WIN_RESERVED_DEVICE_NAMES:
                raise ValueError(f"Reserved Windows device name in path: {rel_posix}")
    return Path(*p.parts)


def resolve_pre_sync_backup_mode(cfg: Dict[str, Any], override: Optional[str] = None) -> str:
    """Resolve pre-sync backup mode to 'delta' (default), 'full', or 'off'."""
    raw = str(override if override is not None else cfg.get("pre_sync_backup", "delta")).strip().lower()
    if raw in ("0", "false", "no", "none", "off", "skip"):
        return "off"
    if raw == "full":
        return "full"
    return "delta"


def run_pre_sync_backup(
    cfg: Dict[str, Any],
    server_dir: str | Path,
    plan: Dict[str, Any],
    *,
    transfer_id: str = "",
    backup_mode: Optional[str] = None,
    progress_cb: Optional[Callable[[int, str], None]] = None,
) -> Optional[Path]:
    """Run the configured pre-sync safety backup ('delta', 'full', or 'off') if changes affect existing local world."""
    server_path = Path(server_dir).expanduser().resolve()
    has_world = any((server_path / d).is_dir() for d in get_world_dirs(server_path))
    has_deletes = bool(plan.get("to_delete") or [])
    has_overwrites = any(
        (server_path / str(item.get("path") or "")).exists()
        for item in (plan.get("to_download") or [])
        if isinstance(item, dict) and item.get("path")
    )
    has_changes = bool((plan.get("to_download") or []) or has_deletes)
    mode = resolve_pre_sync_backup_mode(cfg, override=backup_mode)
    if (not has_world and not has_deletes and not has_overwrites) or not has_changes or mode == "off":
        return None
    keep = int(cfg.get("backup_retention", 10))
    if mode == "full":
        if progress_cb is not None:
            progress_cb(0, "Creating full pre-sync backup...")
        return create_verified_tar_backup(
            server_path,
            cfg["backups_dir"],
            keep=keep,
            progress_cb=progress_cb,
            cluster_id=str(cfg.get("cluster_id") or ""),
        )
    if progress_cb is not None:
        progress_cb(0, "Creating delta pre-sync backup...")
    return create_delta_pre_sync_backup(
        server_path,
        cfg["backups_dir"],
        plan,
        transfer_id=transfer_id,
        keep=keep,
        progress_cb=progress_cb,
        cluster_id=str(cfg.get("cluster_id") or ""),
    )


def get_world_dirs(server_dir: Path) -> List[str]:
    """Dynamically detect world directory names from server.properties."""
    level_name = "world"
    prop_path = server_dir / "server.properties"
    if prop_path.exists():
        try:
            for line in prop_path.read_text(encoding="utf-8", errors="replace").splitlines():
                if "=" in line and not line.strip().startswith("#"):
                    k, v = line.split("=", 1)
                    if k.strip() == "level-name" and v.strip():
                        level_name = _safe_level_name(v.strip())
                        break
        except Exception:
            pass

    dirs = [level_name]
    for suffix in ("_nether", "_the_end"):
        dirs.append(level_name + suffix)
    for fallback in ("world", "world_nether", "world_the_end"):
        if fallback not in dirs:
            dirs.append(fallback)
    return dirs


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _tar_exclude_filter(rel_parts: tuple[str, ...]) -> bool:
    if not rel_parts:
        return False
    top = rel_parts[0]
    if top in TAR_EXCLUDE_TOP:
        return True
    for pref in TAR_EXCLUDE_PREFIXES:
        if top.startswith(pref):
            return True
    return False


def verify_tar_backup(archive_path: str | Path, *, deep: bool = True) -> tuple[bool, str]:
    """Verify .tar.gz backup using its .sha256 sidecar (and full tar stream when `deep=True`)."""
    archive = Path(archive_path)
    checksum_file = Path(f"{archive}.sha256")
    if archive.is_symlink() or checksum_file.is_symlink():
        return False, "Refusing symlinked backup archive or checksum"
    if not archive.is_file() or archive.stat().st_size <= 0:
        return False, f"Backup archive missing or empty: {archive}"
    if not checksum_file.is_file() or checksum_file.stat().st_size <= 0:
        return False, f"Checksum sidecar missing or empty: {checksum_file}"

    try:
        raw = checksum_file.read_text(encoding="utf-8", errors="replace").strip()
        parts = raw.split(None, 1)
        if len(parts) < 1 or len(parts[0]) != 64:
            return False, f"Malformed checksum file: {checksum_file}"
        expected = parts[0].lower()
        if len(parts) == 2:
            recorded_name = Path(parts[1].strip().lstrip("*")).name
            if recorded_name and recorded_name != archive.name:
                return False, f"Checksum filename mismatch ({recorded_name} != {archive.name})"
        actual = sha256_file(archive).lower()
        if actual != expected:
            return False, f"SHA-256 mismatch for {archive.name}"
        if deep:
            with tarfile.open(archive, "r:gz") as tf:
                for member in tf:
                    _ = member.name
        return True, "Verified"
    except Exception as e:
        return False, f"Backup verification failed: {e}"


def _unique_tar_name(backup_path: Path, prefix: str) -> str:
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    name = f"{prefix}{timestamp}{TAR_BACKUP_SUFFIX}"
    if not (backup_path / name).exists() and not (backup_path / f"{name}.sha256").exists():
        return name
    suffix = 1
    while True:
        cand = f"{prefix}{timestamp}_{suffix}{TAR_BACKUP_SUFFIX}"
        if not (backup_path / cand).exists() and not (backup_path / f"{cand}.sha256").exists():
            return cand
        suffix += 1


def _finalize_tar_archive(
    stage_dir: Path,
    stage_archive: Path,
    stage_checksum: Path,
    backup_path: Path,
    name: str,
    *,
    prefix: str,
    keep: int,
    progress_cb: Optional[Callable[[int, str], None]] = None,
    pct_checksum: int = 85,
    pct_verify: int = 92,
    server_path: Path | None = None,
    cluster_id: str = "",
) -> Path:
    """Write .sha256 sidecar, verify tar archive, move atomically into backup_path, and prune old archives."""
    final_archive = backup_path / name
    final_checksum = backup_path / f"{name}.sha256"
    if progress_cb is not None:
        progress_cb(pct_checksum, "Computing SHA-256 checksum...")
    digest = sha256_file(stage_archive)
    stage_checksum.write_text(f"{digest}  {name}\n", encoding="utf-8")

    if progress_cb is not None:
        progress_cb(pct_verify, "Verifying archive integrity...")
    ok, vmsg = verify_tar_backup(stage_archive)
    if not ok:
        raise RuntimeError(vmsg)

    os.replace(stage_checksum, final_checksum)
    try:
        os.replace(stage_archive, final_archive)
    except Exception:
        try:
            os.replace(final_checksum, stage_checksum)
        except Exception:
            pass
        raise

    shutil.rmtree(stage_dir, ignore_errors=True)
    _prune_verified_archives(
        backup_path,
        prefix=prefix,
        keep=keep,
        server_path=server_path,
        cluster_id=cluster_id,
    )
    if progress_cb is not None:
        progress_cb(100, f"Verified backup created: {final_archive.name}")
    return final_archive


def _collect_server_entries(
    server_path: Path,
    *,
    only_top_lower: set[str] | None = None,
) -> list[tuple[Path, str, int, int]]:
    """Collect sorted (full_path, rel_posix, size, mtime_ns) for non-excluded server files."""
    entries: list[tuple[Path, str, int, int]] = []
    world_names = set(get_world_dirs(server_path))
    seen_dirs: set[str] = {os.path.normcase(os.path.realpath(server_path))}

    stack: list[tuple[Path, tuple[str, ...]]] = [(server_path, ())]
    while stack:
        cur_p, rel_parts = stack.pop()
        subdirs: list[tuple[str, Path, tuple[str, ...]]] = []
        try:
            with os.scandir(cur_p) as it:
                for de in it:
                    name = de.name
                    if not rel_parts and only_top_lower is not None and name.lower() not in only_top_lower:
                        continue
                    child_parts = rel_parts + (name,)
                    if _tar_exclude_filter(child_parts):
                        continue
                    is_sym = de.is_symlink()
                    if is_sym:
                        # Allow only top-level valid world-directory symlinks; fail closed on any other non-excluded symlink.
                        if not rel_parts and name in world_names:
                            if not de.is_dir(follow_symlinks=True):
                                raise RuntimeError(f"World directory '{name}' is a broken symlink: {de.path}")
                            real_d = os.path.normcase(os.path.realpath(de.path))
                            if real_d not in seen_dirs:
                                seen_dirs.add(real_d)
                                subdirs.append((name, Path(de.path), child_parts))
                            continue
                        raise RuntimeError(
                            f"Unsupported symlink in backup server path '{'/'.join(child_parts)}'. "
                            "Only top-level world directory symlinks are allowed."
                        )
                    if de.is_dir(follow_symlinks=False):
                        real_d = os.path.normcase(os.path.realpath(de.path))
                        if real_d in seen_dirs:
                            continue
                        seen_dirs.add(real_d)
                        subdirs.append((name, Path(de.path), child_parts))
                    elif de.is_file(follow_symlinks=False):
                        try:
                            st_f = de.stat(follow_symlinks=False)
                        except OSError as exc:
                            raise RuntimeError(
                                f"Cannot stat server file '{'/'.join(child_parts)}' during backup: {exc}"
                            ) from exc
                        mtime_ns = int(getattr(st_f, "st_mtime_ns", int(st_f.st_mtime * 1_000_000_000)))
                        rel_posix = "/".join(child_parts)
                        entries.append((Path(de.path), rel_posix, int(st_f.st_size), mtime_ns))
        except OSError as exc:
            rel_dir = "/".join(rel_parts) or "."
            raise RuntimeError(f"Cannot read server directory '{rel_dir}' during backup: {exc}") from exc

        subdirs.sort(key=lambda x: x[0])
        for _, child_p, child_parts in reversed(subdirs):
            stack.append((child_p, child_parts))

    entries.sort(key=lambda item: item[1])
    return entries


def _collect_empty_server_dirs(server_path: Path) -> list[str]:
    """Collect relative POSIX paths of empty non-excluded directories under server_path."""
    empty_dirs: list[str] = []
    seen_dirs: set[str] = {os.path.normcase(os.path.realpath(server_path))}
    stack: list[tuple[Path, tuple[str, ...]]] = [(server_path, ())]
    while stack:
        cur_p, rel_parts = stack.pop()
        subdirs: list[tuple[str, Path, tuple[str, ...]]] = []
        has_entry = False
        try:
            with os.scandir(cur_p) as it:
                for de in it:
                    name = de.name
                    child_parts = rel_parts + (name,)
                    if _tar_exclude_filter(child_parts):
                        continue
                    has_entry = True
                    if de.is_symlink():
                        continue
                    if de.is_dir(follow_symlinks=False):
                        real_d = os.path.normcase(os.path.realpath(de.path))
                        if real_d not in seen_dirs:
                            seen_dirs.add(real_d)
                            subdirs.append((name, Path(de.path), child_parts))
        except OSError:
            continue
        if rel_parts and not has_entry:
            empty_dirs.append("/".join(rel_parts))
        subdirs.sort(key=lambda x: x[0])
        for _, child_p, child_parts in reversed(subdirs):
            stack.append((child_p, child_parts))
    return sorted(empty_dirs)


def _hash_server_entries(
    entries: list[tuple[Path, str, int, int]],
    *,
    base_files: dict[str, dict[str, Any]] | None = None,
    progress_cb: Optional[Callable[[int, str], None]] = None,
    pct_start: int = 0,
    pct_span: int = 35,
    label: str = "Hashing",
) -> dict[str, dict[str, Any]]:
    """Compute metadata {rel_posix: {sha256, size, mtime_ns}}, skipping SHA-256 reads when stat matches `base_files`."""
    out: dict[str, dict[str, Any]] = {}
    to_hash: list[tuple[Path, str, int, int]] = []
    base = base_files or {}
    for fp, rel_posix, size, mtime_ns in entries:
        b = base.get(rel_posix)
        if b and int(b.get("size", -1)) == size and int(b.get("mtime_ns", -1)) == mtime_ns and b.get("sha256"):
            out[rel_posix] = {
                "sha256": str(b["sha256"]).lower(),
                "size": size,
                "mtime_ns": mtime_ns,
            }
        else:
            to_hash.append((fp, rel_posix, size, mtime_ns))

    total = len(to_hash)
    if total == 0:
        return out

    workers = min(8, os.cpu_count() or 4, total)

    def _work(item: tuple[Path, str, int, int]) -> tuple[str, str, int, int]:
        fp, rel_posix, size, mtime_ns = item
        return rel_posix, sha256_file(fp).lower(), size, mtime_ns

    if workers > 1 and total >= 8:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for idx, (rel_posix, digest, size, mtime_ns) in enumerate(pool.map(_work, to_hash), 1):
                out[rel_posix] = {"sha256": digest, "size": size, "mtime_ns": mtime_ns}
                if progress_cb is not None and (idx % 25 == 0 or idx == total):
                    progress_cb(pct_start + int((idx / total) * pct_span), f"{label} {idx}/{total} files...")
    else:
        for idx, item in enumerate(to_hash, 1):
            rel_posix, digest, size, mtime_ns = _work(item)
            out[rel_posix] = {"sha256": digest, "size": size, "mtime_ns": mtime_ns}
            if progress_cb is not None and (idx % 25 == 0 or idx == total):
                progress_cb(pct_start + int((idx / total) * pct_span), f"{label} {idx}/{total} files...")
    return out


def create_verified_tar_backup(
    server_dir: str | Path,
    backup_dir: str | Path,
    keep: int = 10,
    progress_cb: Optional[Callable[[int, str], None]] = None,
    *,
    cluster_id: str = "",
) -> Path:
    """Create a verified minecraft-server-YYYY-MM-DD_HH-MM-SS.tar.gz + .sha256 backup."""
    server_path = Path(server_dir).expanduser().resolve()
    backup_path = Path(backup_dir).expanduser().resolve()
    if not server_path.is_dir():
        raise RuntimeError(f"Server directory not found: {server_path}")
    backup_path.mkdir(parents=True, exist_ok=True)

    name = _unique_tar_name(backup_path, TAR_BACKUP_PREFIX)
    stage_dir = Path(tempfile.mkdtemp(prefix=".mcserver-backup-", dir=str(backup_path)))
    stage_archive = stage_dir / name
    stage_checksum = stage_dir / f"{name}.sha256"
    manifest_stage = stage_dir / BACKUP_MANIFEST_NAME

    entries = _collect_server_entries(server_path)
    empty_dirs = _collect_empty_server_dirs(server_path)
    if not entries and not empty_dirs:
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise RuntimeError(f"No server files found to back up in {server_path}")

    try:
        file_meta = _hash_server_entries(
            entries,
            progress_cb=progress_cb,
            pct_start=0,
            pct_span=25,
            label="Indexing",
        )
        manifest_obj = {
            "type": "full_backup",
            "version": 1,
            "created_at": datetime.now().isoformat(timespec="seconds"),
            "cluster_id": str(cluster_id or ""),
            "server_uid": _read_server_uid(server_path),
            "server_dir": str(server_path),
            "server_name": server_path.name,
            "files": file_meta,
            "empty_dirs": empty_dirs,
        }
        manifest_stage.write_text(json.dumps(manifest_obj, separators=(",", ":")), encoding="utf-8")

        total = len(entries)
        with tarfile.open(stage_archive, "w:gz", compresslevel=6) as tf:
            # Store backup manifest first so differential checks can inspect it without scanning the full tar.
            tf.add(manifest_stage, arcname=f"./{BACKUP_MANIFEST_NAME}", recursive=False)
            for idx, (fp, rel_posix, _sz, _mt) in enumerate(entries, 1):
                tf.add(fp, arcname=f"./{rel_posix}", recursive=False)
                if progress_cb is not None and (idx % 25 == 0 or idx == total):
                    progress_cb(25 + int((idx / total) * 55), f"Archiving {idx}/{total} files...")
            for ed_rel in empty_dirs:
                ed_p = server_path / ed_rel
                if ed_p.is_dir() and not ed_p.is_symlink():
                    tf.add(ed_p, arcname=f"./{ed_rel}", recursive=False)

        return _finalize_tar_archive(
            stage_dir,
            stage_archive,
            stage_checksum,
            backup_path,
            name,
            prefix=TAR_BACKUP_PREFIX,
            keep=keep,
            progress_cb=progress_cb,
            server_path=server_path,
            cluster_id=cluster_id,
        )
    except Exception:
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise


def create_delta_pre_sync_backup(
    server_dir: str | Path,
    backup_dir: str | Path,
    plan: Dict[str, Any],
    *,
    transfer_id: str = "",
    keep: int = 10,
    progress_cb: Optional[Callable[[int, str], None]] = None,
    cluster_id: str = "",
) -> Optional[Path]:
    """Create a fast, verified delta backup of only files overwritten or deleted by an incoming sync plan."""
    server_path = Path(server_dir).expanduser().resolve()
    backup_path = Path(backup_dir).expanduser().resolve()
    if not server_path.is_dir():
        raise RuntimeError(f"Server directory not found: {server_path}")
    backup_path.mkdir(parents=True, exist_ok=True)
    world_names = _world_dir_names_for_server(server_path)

    backed_up_rel: list[str] = []
    seen_rel: set[str] = set()
    newly_added_rel: list[str] = []
    seen_new: set[str] = set()

    for item in (plan.get("to_download") or []):
        rel_posix = _strip_dot_slash(str(item.get("path") or ""))
        rel_p = _validate_rel_posix(rel_posix)
        fp = _resolve_delta_target(server_path, rel_p, world_names=world_names)
        if fp.is_file() and not fp.is_symlink():
            if rel_posix not in seen_rel:
                seen_rel.add(rel_posix)
                backed_up_rel.append(rel_posix)
        elif not fp.exists():
            if rel_posix not in seen_new:
                seen_new.add(rel_posix)
                newly_added_rel.append(rel_posix)

    for raw_del in (plan.get("to_delete") or []):
        rel_posix = _strip_dot_slash(str(raw_del))
        rel_p = _validate_rel_posix(rel_posix)
        fp = _resolve_delta_target(server_path, rel_p, world_names=world_names)
        if fp.is_file() and not fp.is_symlink():
            if rel_posix not in seen_rel:
                seen_rel.add(rel_posix)
                backed_up_rel.append(rel_posix)

    backed_up_rel.sort()
    newly_added_rel.sort()
    if not backed_up_rel and not newly_added_rel:
        return None

    name = _unique_tar_name(backup_path, DELTA_BACKUP_PREFIX)
    stage_dir = Path(tempfile.mkdtemp(prefix=".mcserver-delta-bkp-", dir=str(backup_path)))
    stage_archive = stage_dir / name
    stage_checksum = stage_dir / f"{name}.sha256"
    manifest_stage = stage_dir / DELTA_MANIFEST_NAME

    try:
        file_hashes: dict[str, str] = {}
        files_to_pack: list[tuple[Path, str]] = []
        total_changes = max(1, len(backed_up_rel))
        for idx, rel_posix in enumerate(backed_up_rel, 1):
            rel_p = _validate_rel_posix(rel_posix)
            fp = server_path / rel_p
            if fp.is_file() and not fp.is_symlink():
                file_hashes[rel_posix] = sha256_file(fp)
                files_to_pack.append((fp, f"./{rel_posix}"))
            if progress_cb is not None and (idx % 10 == 0 or idx == len(backed_up_rel)):
                progress_cb(int((idx / total_changes) * 35), f"Hashing {idx}/{len(backed_up_rel)} changed...")

        meta = {
            "type": "pre_sync_delta",
            "version": 1,
            "created_at": datetime.now().isoformat(timespec="seconds"),
            "cluster_id": str(cluster_id or ""),
            "server_uid": _read_server_uid(server_path),
            "server_dir": str(server_path),
            "server_name": server_path.name,
            "transfer_id": str(transfer_id or ""),
            "backed_up_files": [rel for rel in backed_up_rel if rel in file_hashes],
            "newly_added": newly_added_rel,
            "file_hashes": file_hashes,
        }
        manifest_stage.write_text(json.dumps(meta, indent=2), encoding="utf-8")

        total_pack = len(files_to_pack)
        with tarfile.open(stage_archive, "w:gz", compresslevel=3) as tf:
            # Put delta manifest FIRST so is_delta_tar_backup identifies delta archives in O(1).
            tf.add(manifest_stage, arcname=f"./{DELTA_MANIFEST_NAME}", recursive=False)
            for idx, (fp, arcname) in enumerate(files_to_pack, 1):
                tf.add(fp, arcname=arcname, recursive=False)
                if progress_cb is not None and (idx % 5 == 0 or idx == total_pack):
                    pct = 35 + int((idx / max(1, total_pack)) * 45)
                    progress_cb(pct, f"Delta backup: {idx}/{total_pack} files...")

        return _finalize_tar_archive(
            stage_dir,
            stage_archive,
            stage_checksum,
            backup_path,
            name,
            prefix=DELTA_BACKUP_PREFIX,
            keep=keep,
            progress_cb=progress_cb,
            pct_checksum=84,
            pct_verify=92,
            server_path=server_path,
            cluster_id=cluster_id,
        )
    except Exception:
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise


def _read_tar_manifest(archive: Path, manifest_name: str) -> dict[str, Any] | None:
    try:
        with tarfile.open(archive, "r:gz") as tf:
            for member in tf:
                clean = _strip_dot_slash(member.name)
                if clean == manifest_name and member.isfile():
                    fh = tf.extractfile(member)
                    if fh is not None:
                        data = json.loads(fh.read().decode("utf-8"))
                        return data if isinstance(data, dict) else None
                # Manifests are always placed first in new archives; stop early for diff/delta checks.
                if manifest_name != BACKUP_MANIFEST_NAME and clean in BACKUP_METADATA_FILES:
                    break
    except Exception:
        pass
    return None


def _read_full_backup_index(archive: Path) -> dict[str, dict[str, Any]]:
    """Read embedded file index from a full backup, or compute/cache member SHA-256s for legacy archives."""
    meta = _read_tar_manifest(archive, BACKUP_MANIFEST_NAME)
    if isinstance(meta, dict) and isinstance(meta.get("files"), dict):
        return dict(meta["files"])

    cache_path = archive.with_name(f".{archive.name}.index.json")
    try:
        st = archive.stat()
        if cache_path.is_file() and not cache_path.is_symlink():
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
            if (
                isinstance(cached, dict)
                and int(cached.get("size", -1)) == int(st.st_size)
                and int(cached.get("mtime_ns", -1)) == int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1_000_000_000)))
                and isinstance(cached.get("files"), dict)
            ):
                return dict(cached["files"])
    except Exception:
        pass

    index: dict[str, dict[str, Any]] = {}
    with tarfile.open(archive, "r:gz") as tf:
        for member in tf:
            if not member.isfile():
                continue
            rel_posix = _strip_dot_slash(member.name)
            if not rel_posix or rel_posix in BACKUP_METADATA_FILES:
                continue
            fh = tf.extractfile(member)
            if fh is None:
                continue
            h = hashlib.sha256()
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
            index[rel_posix] = {"sha256": h.hexdigest().lower(), "size": int(member.size), "mtime_ns": -1}

    try:
        st = archive.stat()
        tmp_cache = cache_path.with_name(f".{cache_path.name}.{os.getpid()}.tmp")
        tmp_cache.write_text(
            json.dumps({
                "size": int(st.st_size),
                "mtime_ns": int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1_000_000_000))),
                "files": index,
            }, separators=(",", ":")),
            encoding="utf-8",
        )
        os.replace(tmp_cache, cache_path)
    except Exception:
        pass
    return index


def _protected_full_base_names(backup_path: Path) -> set[str]:
    """Return full backup filenames still referenced by verified differential backups."""
    protected: set[str] = set()
    for diff_arc in backup_path.glob(f"{DIFF_BACKUP_PREFIX}*{TAR_BACKUP_SUFFIX}"):
        if not diff_arc.is_file():
            continue
        ok, _ = verify_tar_backup(diff_arc, deep=False)
        if not ok:
            continue
        meta = _read_tar_manifest(diff_arc, DIFF_MANIFEST_NAME)
        base_name = str((meta or {}).get("base_archive") or "").strip()
        if base_name:
            protected.add(base_name)
    return protected


def _prune_verified_archives(
    backup_path: Path,
    *,
    prefix: str,
    keep: int,
    server_path: Path | None = None,
    cluster_id: str = "",
) -> None:
    if not backup_path.is_dir():
        return
    keep = max(1, int(keep))

    def _archive_sort_key(a: Path) -> tuple[str, int, str]:
        stem = a.name
        if stem.endswith(TAR_BACKUP_SUFFIX):
            stem = stem[: -len(TAR_BACKUP_SUFFIX)]
        m_num = re.match(r"^(.*)_(\d+)$", stem)
        if m_num:
            return (m_num.group(1), int(m_num.group(2)), a.name)
        return (stem, 0, a.name)

    archives = sorted(backup_path.glob(f"{prefix}*{TAR_BACKUP_SUFFIX}"), key=_archive_sort_key)
    if len(archives) <= keep:
        return
    resolved_srv = Path(os.path.realpath(server_path)) if server_path is not None else None
    protected = _protected_full_base_names(backup_path) if prefix == TAR_BACKUP_PREFIX else set()
    kept = 0
    for archive in reversed(archives):
        if not archive.is_file():
            continue
        ok, _ = verify_tar_backup(archive, deep=False)
        if not ok:
            continue
        if resolved_srv is not None:
            om = read_backup_owner_meta(archive)
            if not om.get("cluster_id") and not om.get("server_dir"):
                # Never auto-prune legacy untagged archives in a shared folder.
                continue
            ok_own, _ = _check_backup_belongs_to_server(archive, resolved_srv, cluster_id=cluster_id)
            if not ok_own:
                continue
        if kept < keep:
            kept += 1
            continue
        if archive.name in protected:
            continue
        archive.unlink(missing_ok=True)
        Path(f"{archive}.sha256").unlink(missing_ok=True)
        archive.with_name(f".{archive.name}.index.json").unlink(missing_ok=True)


def prune_tar_backups(
    backup_dir: str | Path,
    keep: int = 10,
    *,
    server_dir: str | Path | None = None,
    cluster_id: str = "",
) -> None:
    _prune_verified_archives(
        Path(backup_dir).expanduser(),
        prefix=TAR_BACKUP_PREFIX,
        keep=keep,
        server_path=Path(server_dir).expanduser() if server_dir is not None else None,
        cluster_id=cluster_id,
    )


def is_delta_tar_backup(archive_path: str | Path) -> bool:
    archive = Path(archive_path)
    if archive.name.startswith(DELTA_BACKUP_PREFIX):
        return True
    try:
        with tarfile.open(archive, "r:gz") as tf:
            first = next(iter(tf), None)
            if first is not None and _strip_dot_slash(first.name) == DELTA_MANIFEST_NAME:
                return True
    except Exception:
        pass
    return False


def is_diff_tar_backup(archive_path: str | Path) -> bool:
    archive = Path(archive_path)
    if archive.name.startswith(DIFF_BACKUP_PREFIX):
        return True
    try:
        with tarfile.open(archive, "r:gz") as tf:
            first = next(iter(tf), None)
            if first is not None and _strip_dot_slash(first.name) == DIFF_MANIFEST_NAME:
                return True
    except Exception:
        pass
    return False


def get_tar_backup_kind(archive_path: str | Path) -> str:
    if is_diff_tar_backup(archive_path):
        return "diff"
    if is_delta_tar_backup(archive_path):
        return "delta"
    return "full"


def _read_server_uid(server_path: Path) -> str:
    """Read local server_uid from ``.pmw-server.json`` if present (never raises)."""
    marker = Path(server_path) / ".pmw-server.json"
    if not marker.is_file() or marker.is_symlink():
        return ""
    try:
        data = json.loads(marker.read_text(encoding="utf-8", errors="replace"))
        if isinstance(data, dict):
            return str(data.get("server_uid") or "").strip()
    except Exception:
        pass
    return ""


def read_backup_owner_meta(archive_path: str | Path) -> dict[str, str]:
    """Read cluster_id, server_uid, and server_dir owner metadata stored in a verified tar archive."""
    archive = Path(archive_path)
    kind = get_tar_backup_kind(archive)
    manifest_name = {
        "diff": DIFF_MANIFEST_NAME,
        "delta": DELTA_MANIFEST_NAME,
    }.get(kind, BACKUP_MANIFEST_NAME)
    meta = _read_tar_manifest(archive, manifest_name)
    if not isinstance(meta, dict):
        return {}
    return {
        "cluster_id": str(meta.get("cluster_id") or "").strip(),
        "server_uid": str(meta.get("server_uid") or "").strip(),
        "server_dir": str(meta.get("server_dir") or "").strip(),
        "server_name": str(meta.get("server_name") or "").strip(),
    }


def _check_backup_belongs_to_server(
    archive: Path,
    server_path: Path,
    *,
    cluster_id: str = "",
    force: bool = False,
) -> tuple[bool, str]:
    if force:
        return True, ""
    om = read_backup_owner_meta(archive)
    m_cid = om.get("cluster_id") or ""
    m_uid = om.get("server_uid") or ""
    m_srv = om.get("server_dir") or ""
    cid_clean = str(cluster_id or "").strip()
    if m_cid and cid_clean and m_cid != cid_clean:
        return (
            False,
            f"Backup '{archive.name}' belongs to cluster '{m_cid}', not '{cid_clean}'. "
            "Refusing cross-server restore (use --force to override).",
        )
    cur_uid = _read_server_uid(server_path)
    if m_uid and cur_uid:
        if m_uid != cur_uid:
            return (
                False,
                f"Backup '{archive.name}' belongs to a different server instance (server_uid mismatch). "
                "Refusing cross-server restore (use --force to override).",
            )
        # Same server_uid matches even if the user renamed/moved their local server folder.
        return True, ""
    if m_cid and cid_clean:
        # Legacy backup or server without .pmw-server.json: fall back to matching cluster_id.
        return True, ""
    if m_srv:
        norm_meta_srv = os.path.normcase(os.path.realpath(m_srv))
        norm_cur_srv = os.path.normcase(str(server_path))
        if norm_meta_srv != norm_cur_srv:
            return (
                False,
                f"Backup '{archive.name}' was created for '{m_srv}', not '{server_path}'. "
                "Refusing cross-server restore (use --force to override).",
            )
    return True, ""


def _find_latest_verified_full(
    backup_path: Path,
    *,
    server_path: Path | None = None,
    cluster_id: str = "",
) -> Path | None:
    fulls = sorted(
        (p for p in backup_path.glob(f"{TAR_BACKUP_PREFIX}*{TAR_BACKUP_SUFFIX}") if p.is_file()),
        key=lambda x: x.stat().st_mtime,
        reverse=True,
    )
    for cand in fulls:
        ok, _ = verify_tar_backup(cand, deep=False)
        if not ok:
            continue
        if server_path is not None:
            ok_own, _ = _check_backup_belongs_to_server(cand, server_path, cluster_id=cluster_id)
            if not ok_own:
                continue
        return cand
    return None


def create_differential_tar_backup(
    server_dir: str | Path,
    backup_dir: str | Path,
    *,
    keep: int = 10,
    progress_cb: Optional[Callable[[int, str], None]] = None,
    cluster_id: str = "",
) -> Dict[str, Any]:
    """Create a verified differential backup (changes/deletions since the latest Full backup).

    If no verified Full backup exists yet, automatically creates a Full baseline backup instead.
    Returns metadata dict: {archive, kind ('diff'|'full'|'unchanged'), base_archive, changed_count, deleted_count, msg}.
    """
    server_path = Path(server_dir).expanduser().resolve()
    backup_path = Path(backup_dir).expanduser().resolve()
    if not server_path.is_dir():
        raise RuntimeError(f"Server directory not found: {server_path}")
    backup_path.mkdir(parents=True, exist_ok=True)

    base_full = _find_latest_verified_full(backup_path, server_path=server_path, cluster_id=cluster_id)
    if base_full is None:
        if progress_cb is not None:
            progress_cb(0, "No full base backup yet — creating Full baseline...")
        arc = create_verified_tar_backup(
            server_path,
            backup_path,
            keep=keep,
            progress_cb=progress_cb,
            cluster_id=cluster_id,
        )
        return {
            "archive": arc,
            "kind": "full",
            "base_archive": arc.name,
            "changed_count": 0,
            "deleted_count": 0,
            "msg": f"Full baseline backup created: {arc.name}",
        }

    if progress_cb is not None:
        progress_cb(5, f"Comparing changes against {base_full.name}...")
    base_index = _read_full_backup_index(base_full)
    entries = _collect_server_entries(server_path)
    if not entries:
        raise RuntimeError(f"No server files found to back up in {server_path}")

    cur_meta = _hash_server_entries(
        entries,
        base_files=base_index,
        progress_cb=progress_cb,
        pct_start=10,
        pct_span=35,
        label="Checking",
    )

    changed_rel: list[str] = []
    changed_hashes: dict[str, str] = {}
    for rel_posix, info in sorted(cur_meta.items()):
        b = base_index.get(rel_posix)
        if not b or str(b.get("sha256") or "").lower() != info["sha256"]:
            changed_rel.append(rel_posix)
            changed_hashes[rel_posix] = info["sha256"]

    deleted_rel = sorted(rel for rel in base_index.keys() if rel not in cur_meta)
    if not changed_rel and not deleted_rel:
        if progress_cb is not None:
            progress_cb(100, f"No changes since {base_full.name}")
        return {
            "archive": None,
            "kind": "unchanged",
            "base_archive": base_full.name,
            "changed_count": 0,
            "deleted_count": 0,
            "msg": f"No changes since last Full backup ({base_full.name})",
        }

    name = _unique_tar_name(backup_path, DIFF_BACKUP_PREFIX)
    stage_dir = Path(tempfile.mkdtemp(prefix=".mcserver-diff-bkp-", dir=str(backup_path)))
    stage_archive = stage_dir / name
    stage_checksum = stage_dir / f"{name}.sha256"
    manifest_stage = stage_dir / DIFF_MANIFEST_NAME

    try:
        meta = {
            "type": "diff_backup",
            "version": 1,
            "created_at": datetime.now().isoformat(timespec="seconds"),
            "cluster_id": str(cluster_id or ""),
            "server_uid": _read_server_uid(server_path),
            "server_dir": str(server_path),
            "server_name": server_path.name,
            "base_archive": base_full.name,
            "base_sha256": sha256_file(base_full).lower(),
            "changed_files": changed_hashes,
            "deleted_files": deleted_rel,
            "empty_dirs": [
                d for d in _collect_empty_server_dirs(server_path)
                if not any(f.startswith(d + "/") for f in base_index)
            ],
        }
        manifest_stage.write_text(json.dumps(meta, separators=(",", ":")), encoding="utf-8")

        total_chg = max(1, len(changed_rel))
        with tarfile.open(stage_archive, "w:gz", compresslevel=5) as tf:
            tf.add(manifest_stage, arcname=f"./{DIFF_MANIFEST_NAME}", recursive=False)
            for idx, rel_posix in enumerate(changed_rel, 1):
                fp = server_path / _validate_rel_posix(rel_posix)
                tf.add(fp, arcname=f"./{rel_posix}", recursive=False)
                if progress_cb is not None and (idx % 10 == 0 or idx == len(changed_rel)):
                    progress_cb(45 + int((idx / total_chg) * 35), f"Packing {idx}/{len(changed_rel)} changed...")

        arc = _finalize_tar_archive(
            stage_dir,
            stage_archive,
            stage_checksum,
            backup_path,
            name,
            prefix=DIFF_BACKUP_PREFIX,
            keep=keep,
            progress_cb=progress_cb,
            server_path=server_path,
            cluster_id=cluster_id,
        )
        # Re-prune full archives safely if an older full just lost its last surviving diff child.
        _prune_verified_archives(
            backup_path,
            prefix=TAR_BACKUP_PREFIX,
            keep=keep,
            server_path=server_path,
            cluster_id=cluster_id,
        )
        return {
            "archive": arc,
            "kind": "diff",
            "base_archive": base_full.name,
            "changed_count": len(changed_rel),
            "deleted_count": len(deleted_rel),
            "msg": f"{arc.name} ({len(changed_rel)} changed, {len(deleted_rel)} deleted vs {base_full.name})",
        }
    except Exception:
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise


def create_smart_backup(
    server_dir: str | Path,
    backup_dir: str | Path,
    *,
    mode: str = "diff",
    keep: int = 10,
    progress_cb: Optional[Callable[[int, str], None]] = None,
    cluster_id: str = "",
) -> Dict[str, Any]:
    """Create either a 'diff' (changes-only) or 'full' ('all') verified server backup."""
    norm_mode = str(mode or "diff").strip().lower()
    if norm_mode in ("all", "full"):
        arc = create_verified_tar_backup(
            server_dir,
            backup_dir,
            keep=keep,
            progress_cb=progress_cb,
            cluster_id=cluster_id,
        )
        return {
            "archive": arc,
            "kind": "full",
            "base_archive": arc.name,
            "changed_count": 0,
            "deleted_count": 0,
            "msg": f"Full backup created: {arc.name}",
        }
    return create_differential_tar_backup(
        server_dir,
        backup_dir,
        keep=keep,
        progress_cb=progress_cb,
        cluster_id=cluster_id,
    )


HANDOVER_FULL_FALLBACK_BYTES = 256 * 1024 * 1024
_WORLD_CFG_EXTS = {".properties", ".json", ".yml", ".yaml", ".toml", ".txt", ".cfg", ".conf"}
_WORLD_CFG_MAX_FILE_BYTES = 8 * 1024 * 1024


def _is_world_or_config_entry(rel_posix: str, size: int, world_roots: set[str]) -> bool:
    parts = rel_posix.split("/")
    top = parts[0]
    if top in world_roots:
        return True
    if top == "config" and size <= _WORLD_CFG_MAX_FILE_BYTES:
        return True
    if len(parts) == 1 and size <= _WORLD_CFG_MAX_FILE_BYTES:
        return Path(parts[0]).suffix.lower() in _WORLD_CFG_EXTS
    return False


def _create_world_config_delta_snapshot(
    server_path: Path,
    backup_path: Path,
    entries: list[tuple[Path, str, int, int]],
    *,
    keep: int = 10,
    progress_cb: Optional[Callable[[int, str], None]] = None,
    cluster_id: str = "",
) -> Dict[str, Any]:
    """Create a fast verified delta snapshot of only world directories & small config files."""
    world_exact = {w.strip() for w in get_world_dirs(server_path) if w.strip()}
    world_lower = {w.lower() for w in world_exact}
    selected = [
        item for item in entries
        if _is_world_or_config_entry(item[1], item[2], world_exact)
        or item[1].split("/", 1)[0].lower() in world_lower
    ]
    if not selected:
        arc = create_verified_tar_backup(server_path, backup_path, keep=keep, progress_cb=progress_cb, cluster_id=cluster_id)
        return {
            "archive": arc,
            "kind": "full",
            "base_archive": arc.name,
            "changed_count": 0,
            "deleted_count": 0,
            "msg": f"Full backup created: {arc.name}",
        }

    backup_path.mkdir(parents=True, exist_ok=True)
    name = _unique_tar_name(backup_path, DELTA_BACKUP_PREFIX)
    stage_dir = Path(tempfile.mkdtemp(prefix=".mcserver-delta-bkp-", dir=str(backup_path)))
    stage_archive = stage_dir / name
    stage_checksum = stage_dir / f"{name}.sha256"
    manifest_stage = stage_dir / DELTA_MANIFEST_NAME
    try:
        hashed = _hash_server_entries(
            selected,
            progress_cb=progress_cb,
            pct_start=0,
            pct_span=35,
            label="Hashing world/config",
        )
        backed_up_rel = sorted(hashed.keys())
        meta = {
            "type": "pre_sync_delta",
            "subtype": "handover_world_snapshot",
            "version": 1,
            "created_at": datetime.now().isoformat(timespec="seconds"),
            "cluster_id": str(cluster_id or ""),
            "server_uid": _read_server_uid(server_path),
            "server_dir": str(server_path),
            "server_name": server_path.name,
            "transfer_id": "handover",
            "world_roots": sorted(world_exact),
            "backed_up_files": backed_up_rel,
            "newly_added": [],
            "file_hashes": {k: hashed[k]["sha256"] for k in backed_up_rel},
        }
        manifest_stage.write_text(json.dumps(meta, separators=(",", ":")), encoding="utf-8")

        total_sel = max(1, len(selected))
        with tarfile.open(stage_archive, "w:gz", compresslevel=3) as tf:
            tf.add(manifest_stage, arcname=f"./{DELTA_MANIFEST_NAME}", recursive=False)
            for idx, (fp, rel_posix, _sz, _mt) in enumerate(selected, 1):
                tf.add(fp, arcname=f"./{rel_posix}", recursive=False)
                if progress_cb is not None and (idx % 15 == 0 or idx == total_sel):
                    progress_cb(35 + int((idx / total_sel) * 45), f"Packing {idx}/{total_sel} world/config...")

        arc = _finalize_tar_archive(
            stage_dir,
            stage_archive,
            stage_checksum,
            backup_path,
            name,
            prefix=DELTA_BACKUP_PREFIX,
            keep=keep,
            progress_cb=progress_cb,
            pct_checksum=84,
            pct_verify=92,
            server_path=server_path,
            cluster_id=cluster_id,
        )
        return {
            "archive": arc,
            "kind": "delta",
            "base_archive": "",
            "changed_count": len(backed_up_rel),
            "deleted_count": 0,
            "msg": f"{arc.name} ({len(backed_up_rel)} world/config files)",
        }
    except Exception:
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise


def create_handover_safety_backup(
    server_dir: str | Path,
    backup_dir: str | Path,
    *,
    keep: int = 10,
    full_threshold_bytes: int = HANDOVER_FULL_FALLBACK_BYTES,
    progress_cb: Optional[Callable[[int, str], None]] = None,
    cluster_id: str = "",
) -> Dict[str, Any]:
    """Create a fast pre-handover safety snapshot without re-archiving GBs of unchanged mods/jars."""
    server_path = Path(server_dir).expanduser().resolve()
    backup_path = Path(backup_dir).expanduser().resolve()
    if not server_path.is_dir():
        raise RuntimeError(f"Server directory not found: {server_path}")
    backup_path.mkdir(parents=True, exist_ok=True)

    if _find_latest_verified_full(backup_path, server_path=server_path, cluster_id=cluster_id) is not None:
        return create_differential_tar_backup(server_path, backup_path, keep=keep, progress_cb=progress_cb, cluster_id=cluster_id)

    entries = _collect_server_entries(server_path)
    if not entries:
        raise RuntimeError(f"No server files found to back up in {server_path}")
    total_bytes = sum(sz for _, _, sz, _ in entries)
    if total_bytes <= int(full_threshold_bytes):
        arc = create_verified_tar_backup(server_path, backup_path, keep=keep, progress_cb=progress_cb, cluster_id=cluster_id)
        return {
            "archive": arc,
            "kind": "full",
            "base_archive": arc.name,
            "changed_count": 0,
            "deleted_count": 0,
            "msg": f"Full backup created: {arc.name}",
        }

    return _create_world_config_delta_snapshot(
        server_path,
        backup_path,
        entries,
        keep=keep,
        progress_cb=progress_cb,
        cluster_id=cluster_id,
    )


def list_tar_backups(backup_dir: str | Path, *, include_delta: bool = False) -> List[Dict[str, Any]]:
    p = Path(backup_dir).expanduser()
    if not p.is_dir():
        return []
    candidates: list[tuple[str, Path]] = [
        ("full", a) for a in p.glob(f"{TAR_BACKUP_PREFIX}*{TAR_BACKUP_SUFFIX}")
    ]
    candidates.extend(("diff", a) for a in p.glob(f"{DIFF_BACKUP_PREFIX}*{TAR_BACKUP_SUFFIX}"))
    if include_delta:
        candidates.extend(("delta", a) for a in p.glob(f"{DELTA_BACKUP_PREFIX}*{TAR_BACKUP_SUFFIX}"))
    candidates.sort(key=lambda item: item[1].stat().st_mtime if item[1].exists() else 0.0, reverse=True)
    out: List[Dict[str, Any]] = []
    verified_cache: dict[str, tuple[bool, str]] = {}
    for kind, a in candidates:
        if not a.is_file():
            continue
        verified, reason = verified_cache.setdefault(a.name, verify_tar_backup(a, deep=False))
        row: Dict[str, Any] = {
            "name": a.name,
            "path": str(a),
            "kind": kind,
            "size_mb": round(a.stat().st_size / (1024 * 1024), 2 if kind in ("delta", "diff") else 1),
            "mtime": a.stat().st_mtime,
            "time": datetime.fromtimestamp(a.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
            "verified": verified,
            "verify_msg": reason,
        }
        if kind == "diff":
            meta = _read_tar_manifest(a, DIFF_MANIFEST_NAME) or {}
            base_name_raw = str(meta.get("base_archive") or "").strip()
            base_name = Path(base_name_raw).name if base_name_raw else ""
            row["base_archive"] = base_name
            b_ok = verified_cache.setdefault(base_name, verify_tar_backup(p / base_name, deep=False))[0] if base_name else False
            row["base_verified"] = bool(b_ok)
        om = read_backup_owner_meta(a)
        row["cluster_id"] = om.get("cluster_id", "")
        row["server_dir"] = om.get("server_dir", "")
        out.append(row)
    return out


def restore_delta_backup(
    archive_path: str | Path,
    server_dir: str | Path,
    progress_cb: Optional[Callable[[int, str], None]] = None,
    *,
    cluster_id: str = "",
    force: bool = False,
) -> tuple[bool, str]:
    """Restore only the overwritten/deleted/newly-added files recorded by a pre-sync delta backup."""
    archive = Path(archive_path).expanduser().resolve()
    server_path = Path(server_dir).expanduser().resolve()
    ok, msg = verify_tar_backup(archive)
    if not ok:
        return False, msg
    ok_own, msg_own = _check_backup_belongs_to_server(archive, server_path, cluster_id=cluster_id, force=force)
    if not ok_own:
        return False, msg_own

    stage_dir = Path(tempfile.mkdtemp(prefix=".mcserver-delta-restore-", dir=str(server_path.parent)))
    rollback_dir = server_path.parent / f".mcserver-delta-rollback-{os.getpid()}-{int(time.time() * 1000)}"
    moved_for_rollback: list[Path] = []
    placed_files: list[Path] = []
    server_path.mkdir(parents=True, exist_ok=True)

    try:
        if progress_cb is not None:
            progress_cb(15, "Reading delta backup manifest...")
        meta: dict[str, Any] | None = None
        seen_delta_manifest = False
        safe_members: list[tarfile.TarInfo] = []
        with tarfile.open(archive, "r:gz") as tf:
            for member in tf.getmembers():
                rel = Path(member.name)
                if rel.is_absolute() or ".." in rel.parts or "\\" in member.name or ":" in member.name:
                    raise ValueError(f"Unsafe path in delta archive: {member.name}")
                if member.issym() or member.islnk():
                    raise ValueError(f"Refusing link member in delta archive: {member.name}")
                clean_posix = _strip_dot_slash(member.name)
                if clean_posix == DELTA_MANIFEST_NAME:
                    if seen_delta_manifest:
                        raise ValueError(f"Duplicate delta manifest member in archive: {archive.name}")
                    seen_delta_manifest = True
                    fh = tf.extractfile(member)
                    if fh is not None:
                        max_meta = 32 * 1024 * 1024
                        raw_meta = fh.read(max_meta + 1)
                        if len(raw_meta) > max_meta:
                            raise ValueError("Delta manifest exceeds maximum allowed size (32 MiB)")
                        meta = json.loads(raw_meta.decode("utf-8"))
                elif member.isfile():
                    safe_members.append(member)

            if not isinstance(meta, dict) or meta.get("type") != "pre_sync_delta":
                raise ValueError(f"Archive is not a valid pre-sync delta backup: {archive.name}")

            backed_up_files = [str(x) for x in (meta.get("backed_up_files") or [])]
            newly_added = [str(x) for x in (meta.get("newly_added") or [])]
            file_hashes = meta.get("file_hashes") if isinstance(meta.get("file_hashes"), dict) else {}
            world_names = _world_dir_names_for_server(server_path)
            meta_world_roots = {str(w).strip() for w in (meta.get("world_roots") or []) if str(w).strip()}
            world_names |= meta_world_roots

            removal_rels: list[str] = list(newly_added)
            if meta.get("subtype") == "handover_world_snapshot":
                backed_set = {Path(*_validate_rel_posix(s).parts).as_posix() for s in backed_up_files}
                world_lower = {w.lower() for w in world_names if w.strip()}
                existing_extra = set(removal_rels)
                for _fp, rel_posix, _sz, _mt in _collect_server_entries(server_path, only_top_lower=world_lower):
                    if rel_posix not in backed_set and rel_posix not in existing_extra:
                        removal_rels.append(rel_posix)
                        existing_extra.add(rel_posix)

            for rel_str in backed_up_files + removal_rels:
                rel_p = _validate_rel_posix(rel_str)
                try:
                    _resolve_delta_target(server_path, rel_p, world_names=world_names)
                except ValueError as exc:
                    raise ValueError(f"Unsafe restore path in delta manifest: {rel_str} ({exc})") from exc

            if progress_cb is not None:
                progress_cb(35, f"Extracting {len(safe_members)} delta file(s)...")
            arc_sz = archive.stat().st_size if archive.is_file() else 0
            _safe_extract_tar_members(tf, stage_dir, safe_members, archive_size=arc_sz)

        for rel_str in backed_up_files:
            rel_p = _validate_rel_posix(rel_str)
            staged_fp = stage_dir / rel_p
            if not staged_fp.is_file():
                raise RuntimeError(f"Missing backed-up file in delta archive: {rel_str}")
            exp_sha = str(file_hashes.get(rel_str) or "").lower()
            if exp_sha and sha256_file(staged_fp).lower() != exp_sha:
                raise RuntimeError(f"Delta archive file hash mismatch: {rel_str}")

        rollback_dir.mkdir(parents=True, exist_ok=True)
        if progress_cb is not None:
            progress_cb(65, "Rolling back synced changes...")

        for rel_str in removal_rels:
            rel_p = _validate_rel_posix(rel_str)
            dest = server_path / rel_p
            if dest.is_file() and not dest.is_symlink():
                rb_dest = rollback_dir / rel_p
                rb_dest.parent.mkdir(parents=True, exist_ok=True)
                moved_for_rollback.append(rel_p)
                shutil.move(str(dest), str(rb_dest))
                parent = dest.parent
                while parent != server_path and not parent.is_symlink() and parent.is_dir():
                    try:
                        if any(parent.iterdir()):
                            break
                        parent.rmdir()
                        parent = parent.parent
                    except OSError:
                        break

        for rel_str in backed_up_files:
            rel_p = _validate_rel_posix(rel_str)
            dest = server_path / rel_p
            if (dest.exists() or dest.is_symlink()) and rel_p not in moved_for_rollback:
                rb_dest = rollback_dir / rel_p
                rb_dest.parent.mkdir(parents=True, exist_ok=True)
                moved_for_rollback.append(rel_p)
                shutil.move(str(dest), str(rb_dest))
            staged_fp = stage_dir / rel_p
            dest.parent.mkdir(parents=True, exist_ok=True)
            placed_files.append(dest)
            shutil.move(str(staged_fp), str(dest))

        for rel_str in backed_up_files:
            rel_p = _validate_rel_posix(rel_str)
            dest = server_path / rel_p
            exp_sha = str(file_hashes.get(rel_str) or "").lower()
            if not dest.is_file() or (exp_sha and sha256_file(dest).lower() != exp_sha):
                raise RuntimeError(f"Post-restore verification failed: {rel_str}")

        safe_rmtree(stage_dir)
        safe_rmtree(rollback_dir)
        _supersede_sync_journals(server_path)
        if progress_cb is not None:
            progress_cb(100, "Delta pre-sync state restored and verified.")
        return True, (
            f"Restored pre-sync delta {archive.name} "
            f"({len(backed_up_files)} restored, {len(removal_rels)} added-files removed)"
        )
    except BaseException as e:
        rollback_errors: list[str] = []
        for placed in placed_files:
            try:
                if placed.exists():
                    placed.unlink()
            except OSError as rm_err:
                rollback_errors.append(f"remove staged {placed.name}: {rm_err}")
        restore_rels: list[Path] = list(moved_for_rollback)
        if rollback_dir.is_dir():
            seen_rb = set(restore_rels)
            for cur_r, _dirs, files in os.walk(rollback_dir, topdown=True, followlinks=False):
                for fn in files:
                    rp_rb = (Path(cur_r) / fn).relative_to(rollback_dir)
                    if rp_rb not in seen_rb:
                        restore_rels.append(rp_rb)
                        seen_rb.add(rp_rb)
        for rel_p in restore_rels:
            rb_src = rollback_dir / rel_p
            dest = server_path / rel_p
            if rb_src.exists():
                dest.parent.mkdir(parents=True, exist_ok=True)
                try:
                    shutil.move(str(rb_src), str(dest))
                except Exception as mv_err:
                    rollback_errors.append(f"restore {rel_p.as_posix()}: {mv_err}")
        safe_rmtree(stage_dir)
        if not rollback_errors:
            safe_rmtree(rollback_dir)
        if not isinstance(e, Exception):
            raise
        if rollback_errors:
            return (
                False,
                f"Delta restore failed and rollback was INCOMPLETE ({'; '.join(rollback_errors[:3])}). "
                f"Original files preserved at: {rollback_dir} ({e})",
            )
        return False, f"Delta restore failed safely: {e}"


def _extract_tar_to_stage(archive: Path, stage_dir: Path) -> None:
    """Validate and safely extract regular backup members into `stage_dir`, skipping internal manifests."""
    with tarfile.open(archive, "r:gz") as tf:
        safe_members: list[tarfile.TarInfo] = []
        for member in tf.getmembers():
            rel = Path(member.name)
            if rel.is_absolute() or ".." in rel.parts or "\\" in member.name or ":" in member.name:
                raise ValueError(f"Unsafe path in backup archive: {member.name}")
            if member.issym() or member.islnk():
                raise ValueError(f"Refusing link member in archive: {member.name}")
            if not (member.isreg() or member.isdir()):
                raise ValueError(f"Refusing special file member in archive: {member.name}")
            clean_posix = _strip_dot_slash(member.name)
            if clean_posix in BACKUP_METADATA_FILES:
                continue
            safe_members.append(member)
        arc_sz = archive.stat().st_size if archive.is_file() else 0
        _safe_extract_tar_members(tf, stage_dir, safe_members, archive_size=arc_sz)


def _supersede_sync_journals(server_path: Path) -> None:
    """Disable any old `.apply-journal.json` inside `.mc-sync-rollback` after a deliberate restore."""
    rb_base = server_path / ".mc-sync-rollback"
    if not rb_base.is_dir():
        return
    try:
        for rb_tx in rb_base.iterdir():
            if not rb_tx.is_dir():
                continue
            jp = rb_tx / ".apply-journal.json"
            if jp.is_file():
                sup = rb_tx / ".apply-journal.json.superseded"
                try:
                    os.replace(jp, sup)
                except OSError:
                    jp.unlink(missing_ok=True)
    except OSError:
        pass


def _swap_staged_server_dir(stage_dir: Path, server_path: Path, rollback_dir: Path) -> None:
    symlink_worlds: list[tuple[str, str, Path, Path, Path]] = []
    if server_path.exists():
        # Keep machine-specific launch scripts if present
        for script_name in ("start.sh", "start.bat", "run.sh", "run.bat"):
            local_script = server_path / script_name
            staged_script = stage_dir / script_name
            if local_script.is_file() and not staged_script.exists():
                shutil.copy2(local_script, staged_script)

        # Preserve top-level world directory symlinks by swapping the symlink target directory directly.
        stamp = f"{os.getpid()}-{int(time.time() * 1000)}"
        try:
            for w in get_world_dirs(server_path):
                link_p = server_path / w
                staged_w = stage_dir / w
                if link_p.is_symlink() and link_p.is_dir() and staged_w.is_dir():
                    link_raw = os.readlink(link_p)
                    real_target = link_p.resolve()
                    if real_target == server_path or server_path in real_target.parents:
                        # Internal symlink pointing inside server_path — preserve symlink itself without cross-swap.
                        continue
                    tmp_target = real_target.parent / f".mcserver-world-stage-{w}-{stamp}"
                    bak_target = real_target.parent / f".mcserver-world-bak-{w}-{stamp}"
                    shutil.move(str(staged_w), str(tmp_target))
                    symlink_worlds.append((w, link_raw, real_target, tmp_target, bak_target))
        except BaseException:
            for _, _, _, tmp_target, _ in symlink_worlds:
                if tmp_target.exists():
                    try:
                        safe_rmtree(tmp_target)
                    except Exception:
                        pass
            raise

        shutil.move(str(server_path), str(rollback_dir))

    swapped_world_targets: list[tuple[Path, Path]] = []
    try:
        shutil.move(str(stage_dir), str(server_path))
        for w, link_raw, real_target, tmp_target, bak_target in symlink_worlds:
            if real_target.exists():
                shutil.move(str(real_target), str(bak_target))
                swapped_world_targets.append((real_target, bak_target))
            shutil.move(str(tmp_target), str(real_target))
            link_dst = server_path / w
            if not link_dst.exists() and not link_dst.is_symlink():
                link_dst.symlink_to(link_raw, target_is_directory=True)
    except BaseException:
        for real_target, bak_target in reversed(swapped_world_targets):
            if real_target.exists():
                try:
                    safe_rmtree(real_target)
                except Exception:
                    pass
            if bak_target.exists() and not real_target.exists():
                try:
                    shutil.move(str(bak_target), str(real_target))
                except Exception:
                    pass
        for _, _, _, tmp_target, _ in symlink_worlds:
            if tmp_target.exists():
                try:
                    safe_rmtree(tmp_target)
                except Exception:
                    pass
        if server_path.exists():
            try:
                safe_rmtree(server_path)
            except Exception:
                pass
        raise

    for _, _, _, _, bak_target in symlink_worlds:
        if bak_target.exists():
            safe_rmtree(bak_target)

    if rollback_dir.exists():
        # Reclaim excluded top-level runtime/install directories, salvaged rollback files, & local keys after swap.
        local_key_names = {".mc_project_key", ".remote_console.json", ".mc-sync-rollback"}
        preserve_names = set(TAR_EXCLUDE_TOP) | local_key_names | {".pmw-server.json"}
        reclaim_errors: list[str] = []
        for old_entry in list(rollback_dir.iterdir()):
            ename = old_entry.name
            if ename in preserve_names or (
                ename.startswith(TAR_EXCLUDE_PREFIXES)
                and not ename.startswith((".mcserver-restore-", ".mcserver-backup-"))
            ):
                dst_item = server_path / ename
                if old_entry.exists() or old_entry.is_symlink():
                    if dst_item.exists() or dst_item.is_symlink():
                        if (
                            ename in local_key_names
                            and old_entry.is_file()
                            and not old_entry.is_symlink()
                            and dst_item.is_file()
                            and not dst_item.is_symlink()
                        ):
                            try:
                                if (
                                    old_entry.stat().st_size == dst_item.stat().st_size
                                    and sha256_file(old_entry) == sha256_file(dst_item)
                                ):
                                    continue
                            except OSError:
                                pass
                        reclaim_errors.append(f"'{ename}' already exists in restored dir (original kept in {rollback_dir})")
                        continue
                    try:
                        shutil.move(str(old_entry), str(dst_item))
                    except Exception as mv_exc:
                        reclaim_errors.append(f"failed reclaiming '{ename}': {mv_exc}")
        _supersede_sync_journals(server_path)
        if reclaim_errors:
            raise RuntimeError(
                f"Restore completed, but reclaiming local files was incomplete ({'; '.join(reclaim_errors[:3])}). "
                f"Rollback backup preserved at: {rollback_dir}"
            )
        safe_rmtree(rollback_dir)


def restore_diff_backup(
    archive_path: str | Path,
    server_dir: str | Path,
    progress_cb: Optional[Callable[[int, str], None]] = None,
    *,
    cluster_id: str = "",
    force: bool = False,
) -> tuple[bool, str]:
    """Restore a differential backup by verifying and combining its Base Full archive + diff overlay."""
    archive = Path(archive_path).expanduser().resolve()
    server_path = Path(server_dir).expanduser().resolve()
    ok, msg = verify_tar_backup(archive)
    if not ok:
        return False, msg
    ok_own, msg_own = _check_backup_belongs_to_server(archive, server_path, cluster_id=cluster_id, force=force)
    if not ok_own:
        return False, msg_own

    meta = _read_tar_manifest(archive, DIFF_MANIFEST_NAME)
    if not isinstance(meta, dict) or meta.get("type") != "diff_backup":
        return False, f"Invalid differential backup manifest in {archive.name}"

    base_name = str(meta.get("base_archive") or "").strip()
    base_sha = str(meta.get("base_sha256") or "").strip().lower()
    changed_files = meta.get("changed_files") if isinstance(meta.get("changed_files"), dict) else {}
    deleted_files = [str(x) for x in (meta.get("deleted_files") or [])]

    if not base_name:
        return False, f"Differential backup {archive.name} is missing base_archive metadata."
    base_path = (archive.parent / Path(base_name).name).resolve()
    base_ok, base_msg = verify_tar_backup(base_path)
    if not base_ok:
        return False, f"Base full backup missing or corrupt ({base_name}): {base_msg}"
    if base_sha and sha256_file(base_path).lower() != base_sha:
        return False, f"Base full backup SHA-256 mismatch ({base_name}) — refusing unsafe diff restore."

    stage_dir = Path(tempfile.mkdtemp(prefix=".mcserver-restore-", dir=str(server_path.parent)))
    diff_stage = Path(tempfile.mkdtemp(prefix=".mcserver-diff-extract-", dir=str(server_path.parent)))
    rollback_dir = server_path.parent / f".mcserver-rollback-{os.getpid()}-{int(time.time() * 1000)}"
    try:
        if progress_cb is not None:
            progress_cb(15, f"Extracting base backup {base_path.name}...")
        _extract_tar_to_stage(base_path, stage_dir)

        if progress_cb is not None:
            progress_cb(50, f"Applying differential overlay ({len(changed_files)} changed, {len(deleted_files)} deleted)...")
        for rel_str in deleted_files:
            rel_p = _validate_rel_posix(rel_str)
            target = (stage_dir / rel_p).resolve()
            if target != stage_dir and stage_dir not in target.parents:
                raise ValueError(f"Unsafe delete path in diff manifest: {rel_str}")
            if target.is_file() or target.is_symlink():
                target.unlink()
                parent = target.parent
                while parent != stage_dir and parent.is_dir():
                    try:
                        if any(parent.iterdir()):
                            break
                        parent.rmdir()
                        parent = parent.parent
                    except OSError:
                        break

        _extract_tar_to_stage(archive, diff_stage)
        for rel_str, exp_sha in changed_files.items():
            rel_p = _validate_rel_posix(str(rel_str))
            src = (diff_stage / rel_p).resolve()
            if src != diff_stage and diff_stage not in src.parents:
                raise ValueError(f"Unsafe changed path in diff manifest: {rel_str}")
            if not src.is_file():
                raise RuntimeError(f"Missing changed file in diff archive: {rel_str}")
            if exp_sha and sha256_file(src).lower() != str(exp_sha).lower():
                raise RuntimeError(f"Differential file hash mismatch: {rel_str}")
            dest = (stage_dir / rel_p).resolve()
            if dest != stage_dir and stage_dir not in dest.parents:
                raise ValueError(f"Unsafe target path in diff manifest: {rel_str}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src), str(dest))

        for ed_raw in meta.get("empty_dirs") or []:
            ed_p = _validate_rel_posix(str(ed_raw))
            if not _tar_exclude_filter(ed_p.parts):
                ed_target = (stage_dir / ed_p).resolve()
                if ed_target != stage_dir and stage_dir not in ed_target.parents:
                    raise ValueError(f"Unsafe empty_dir path in diff manifest: {ed_raw}")
                if not ed_target.is_file() and not ed_target.is_symlink():
                    ed_target.mkdir(parents=True, exist_ok=True)

        if progress_cb is not None:
            progress_cb(80, "Swapping staged server state...")
        _swap_staged_server_dir(stage_dir, server_path, rollback_dir)
        safe_rmtree(diff_stage)
        if progress_cb is not None:
            progress_cb(100, "Differential backup restored and verified.")
        return True, f"Restored {archive.name} (base {base_path.name})"
    except BaseException as e:
        if rollback_dir.exists() and not server_path.exists():
            try:
                shutil.move(str(rollback_dir), str(server_path))
            except Exception:
                pass
        safe_rmtree(stage_dir)
        safe_rmtree(diff_stage)
        if not isinstance(e, Exception):
            raise
        return False, f"Differential restore failed: {e}"


def restore_tar_backup(
    archive_path: str | Path,
    server_dir: str | Path,
    progress_cb: Optional[Callable[[int, str], None]] = None,
    *,
    cluster_id: str = "",
    force: bool = False,
) -> tuple[bool, str]:
    archive = Path(archive_path).expanduser().resolve()
    kind = get_tar_backup_kind(archive)
    if kind == "diff":
        return restore_diff_backup(archive, server_dir, progress_cb=progress_cb, cluster_id=cluster_id, force=force)
    if kind == "delta":
        return restore_delta_backup(archive, server_dir, progress_cb=progress_cb, cluster_id=cluster_id, force=force)
    server_path = Path(server_dir).expanduser().resolve()
    ok, msg = verify_tar_backup(archive)
    if not ok:
        return False, msg
    ok_own, msg_own = _check_backup_belongs_to_server(archive, server_path, cluster_id=cluster_id, force=force)
    if not ok_own:
        return False, msg_own

    stage_dir = Path(tempfile.mkdtemp(prefix=".mcserver-restore-", dir=str(server_path.parent)))
    rollback_dir = server_path.parent / f".mcserver-rollback-{os.getpid()}-{int(time.time() * 1000)}"
    try:
        if progress_cb is not None:
            progress_cb(20, "Extracting verified backup into staging...")
        _extract_tar_to_stage(archive, stage_dir)
        meta = _read_tar_manifest(archive, BACKUP_MANIFEST_NAME) or {}
        for ed_raw in meta.get("empty_dirs") or []:
            try:
                ed_p = _validate_rel_posix(str(ed_raw))
            except ValueError:
                continue
            if not _tar_exclude_filter(ed_p.parts):
                ed_target = (stage_dir / ed_p).resolve()
                if ed_target != stage_dir and stage_dir not in ed_target.parents:
                    raise ValueError(f"Unsafe empty_dir path in backup manifest: {ed_raw}")
                if not ed_target.is_file() and not ed_target.is_symlink():
                    ed_target.mkdir(parents=True, exist_ok=True)

        if progress_cb is not None:
            progress_cb(70, "Swapping staged server state...")
        _swap_staged_server_dir(stage_dir, server_path, rollback_dir)
        if progress_cb is not None:
            progress_cb(100, "Backup restored and verified.")
        return True, f"Restored from {archive.name}"
    except BaseException as e:
        if rollback_dir.exists() and not server_path.exists():
            try:
                shutil.move(str(rollback_dir), str(server_path))
            except Exception:
                pass
        shutil.rmtree(stage_dir, ignore_errors=True)
        if not isinstance(e, Exception):
            raise
        return False, f"Restore failed: {e}"


def create_timestamped_backup(
    server_dir: str | Path,
    backup_dir: str | Path,
    keep: int = 5,
    progress_cb: Optional[Callable[[int, str], None]] = None,
) -> Optional[Path]:
    server_path = Path(server_dir).expanduser().resolve()
    backup_path = Path(backup_dir)
    backup_path.mkdir(parents=True, exist_ok=True)

    ts = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    zip_name = f"backup_{ts}.zip"
    target_zip = backup_path / zip_name
    suffix = 1
    while target_zip.exists():
        target_zip = backup_path / f"backup_{ts}_{suffix}.zip"
        suffix += 1

    files_to_zip: List[Path] = []
    world_dirs = get_world_dirs(server_path)
    for d in world_dirs:
        src = server_path / d
        if src.exists():
            files_to_zip.extend([p for p in src.rglob("*") if p.is_file() and not p.is_symlink()])

    if not files_to_zip:
        return None

    stage_zip = target_zip.with_suffix(".zip.part")
    total = len(files_to_zip)
    try:
        with zipfile.ZipFile(stage_zip, "w", zipfile.ZIP_DEFLATED) as zf:
            for i, f in enumerate(files_to_zip):
                zf.write(f, f.relative_to(server_path))
                if progress_cb is not None and (i + 1) % 10 == 0:
                    progress_cb(int((i + 1) / total * 100), f"Backing up: {i + 1}/{total} files")
        os.replace(stage_zip, target_zip)
    except Exception:
        stage_zip.unlink(missing_ok=True)
        raise

    _rotate_backups(backup_path, keep)
    return target_zip


def _rotate_backups(backup_dir: Path, keep: int) -> None:
    keep_n = max(1, int(keep))
    all_zips = list(backup_dir.glob("backup_*.zip"))
    zips = sorted(all_zips, key=lambda x: x.stat().st_mtime, reverse=True)
    if len(zips) > keep_n:
        for i in range(keep_n, len(zips)):
            try:
                zips[i].unlink()
            except Exception as e:
                print(f"Backup: Failed to delete old backup {zips[i].name}: {e}")


def list_backups(backup_dir: str | Path) -> List[Dict[str, Any]]:
    p = Path(backup_dir)
    if not p.exists():
        return []
    results = list_tar_backups(p)
    zips = sorted(p.glob("backup_*.zip"), key=lambda x: x.stat().st_mtime, reverse=True)
    for z in zips:
        size_mb = round(z.stat().st_size / (1024 * 1024), 1)
        results.append({
            "name": z.name,
            "size_mb": size_mb,
            "time": datetime.fromtimestamp(z.stat().st_mtime).strftime("%d %b %Y, %I:%M %p"),
        })
    return results


def safe_rmtree(path: Path) -> None:
    root_abs = os.path.abspath(str(path))

    def handle_remove_readonly(func, path_str, exc_info):
        if os.name != "nt":
            parent_dir = os.path.dirname(os.path.abspath(path_str))
            if parent_dir == root_abs or parent_dir.startswith(root_abs + os.sep):
                if not os.path.islink(parent_dir):
                    try:
                        os.chmod(parent_dir, stat.S_IRWXU)
                    except OSError:
                        pass
        if not os.path.islink(path_str):
            mode = (stat.S_IRWXU if os.path.isdir(path_str) else (stat.S_IRUSR | stat.S_IWUSR)) if os.name != "nt" else stat.S_IWRITE
            os.chmod(path_str, mode)
        func(path_str)

    for _attempt in range(5):
        try:
            if path.exists() or path.is_symlink():
                if path.is_symlink() or path.is_file():
                    path.unlink()
                else:
                    shutil.rmtree(str(path), onerror=handle_remove_readonly)
            if not path.exists() and not path.is_symlink():
                return
        except Exception:
            time.sleep(0.15)
    if path.exists() or path.is_symlink():
        shutil.rmtree(str(path), onerror=handle_remove_readonly)


def copy_world(
    src_dir: str | Path,
    dst_dir: str | Path,
    progress_cb: Optional[Callable[[int, str], None]] = None,
) -> None:
    src_path = Path(src_dir)
    dst_path = Path(dst_dir)
    dst_path.mkdir(parents=True, exist_ok=True)

    world_dirs = get_world_dirs(src_path)
    for i, d in enumerate(world_dirs):
        s = src_path / d
        t = dst_path / d
        if s.exists():
            stage = Path(tempfile.mkdtemp(prefix=f".copy-stage-{d}-", dir=str(dst_path)))
            bak_dir = dst_path / f".copy-bak-{d}-{os.getpid()}-{int(time.time() * 1000)}"
            try:
                safe_rmtree(stage)
                shutil.copytree(s, stage)
                moved_old = False
                if t.exists() or t.is_symlink():
                    shutil.move(str(t), str(bak_dir))
                    moved_old = True
                try:
                    os.replace(stage, t)
                except Exception:
                    if moved_old and bak_dir.exists() and not t.exists():
                        shutil.move(str(bak_dir), str(t))
                    raise
                if moved_old and bak_dir.exists():
                    safe_rmtree(bak_dir)
            except Exception:
                safe_rmtree(stage)
                raise
        if progress_cb is not None:
            progress_cb(int((i + 1) / len(world_dirs) * 100), f"Syncing {d}...")


def restore_backup(
    backup_zip: str | Path,
    server_dir: str | Path,
    progress_cb: Optional[Callable[[int, str], None]] = None,
) -> bool:
    p = Path(backup_zip)
    if p.name.endswith(TAR_BACKUP_SUFFIX):
        ok, _ = restore_tar_backup(p, server_dir, progress_cb=progress_cb)
        return ok

    server_path = Path(server_dir).expanduser().resolve()
    if not p.exists() or not p.is_file():
        return False
    stage_root: Path | None = None
    rollback_root: Path | None = None
    preserve_rollback = False
    try:
        cb = progress_cb if progress_cb is not None else (lambda *_: None)
        cb(10, "Reading backup archive...")
        world_dirs = get_world_dirs(server_path)
        server_path.mkdir(parents=True, exist_ok=True)
        stamp = f"{os.getpid()}-{int(time.time() * 1000)}"
        stage_root = server_path / f".zip-restore-stage-{stamp}"
        rollback_root = server_path / f".zip-restore-rollback-{stamp}"
        if stage_root.exists():
            safe_rmtree(stage_root)
        if rollback_root.exists():
            safe_rmtree(rollback_root)

        with zipfile.ZipFile(p, "r") as zf:
            infos = zf.infolist()
            world_infos = [
                info for info in infos
                if any(info.filename.startswith(w + "/") for w in world_dirs)
            ]
            if not world_infos:
                return False
            stage_resolved = stage_root.resolve()
            for info in world_infos:
                rel_name = info.filename
                if rel_name.startswith("/") or "\\" in rel_name or ":" in rel_name or ".." in Path(rel_name).parts:
                    return False
                # Reject Unix symlinks inside zip archives (external_attr upper 16 bits == S_IFLNK 0120000)
                if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                    return False
                dest = (stage_resolved / rel_name).resolve()
                if dest != stage_resolved and stage_resolved not in dest.parents:
                    return False

            stage_root.mkdir(parents=True, exist_ok=True)
            cb(40, "Extracting backup to staging...")
            zip_sz = p.stat().st_size if p.is_file() else 0
            _safe_extract_zip_members(zf, stage_root, world_infos, archive_size=zip_sz)

        present_worlds = [w for w in world_dirs if (stage_root / w).is_dir()]
        if not present_worlds:
            return False

        cb(80, "Swapping verified world directories...")
        rollback_root.mkdir(parents=True, exist_ok=True)
        swapped: list[str] = []
        moved_old: list[str] = []
        try:
            for w in present_worlds:
                src_w = stage_root / w
                dst_w = server_path / w
                bak_w = rollback_root / w
                if dst_w.exists():
                    os.replace(dst_w, bak_w)
                    moved_old.append(w)
                os.replace(src_w, dst_w)
                swapped.append(w)
        except BaseException:
            for w in reversed(swapped):
                dst_w = server_path / w
                if dst_w.exists():
                    try:
                        safe_rmtree(dst_w)
                    except Exception:
                        preserve_rollback = True
            for w in moved_old:
                bak_w = rollback_root / w
                dst_w = server_path / w
                if bak_w.exists():
                    if not dst_w.exists():
                        try:
                            os.replace(bak_w, dst_w)
                        except Exception:
                            preserve_rollback = True
                    else:
                        preserve_rollback = True
            if preserve_rollback:
                print(
                    f"[WARN] Incomplete rollback after zip restore error; previous world preserved at: {rollback_root}",
                    file=sys.stderr,
                )
            raise

        cb(100, "Backup restored.")
        return True
    except BaseException as exc:
        if not isinstance(exc, Exception):
            raise
        return False
    finally:
        if stage_root is not None and stage_root.exists():
            safe_rmtree(stage_root)
        if rollback_root is not None and rollback_root.exists() and not preserve_rollback:
            safe_rmtree(rollback_root)
