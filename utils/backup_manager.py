from __future__ import annotations

import hashlib
import os
import shutil
import stat
import tarfile
import tempfile
import time
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional


TAR_BACKUP_PREFIX = "minecraft-server-"
TAR_BACKUP_SUFFIX = ".tar.gz"
TAR_EXCLUDE_TOP = {"cache", "logs", "libraries", "versions", ".paper", ".fabric", "crash-reports", "backups"}
TAR_EXCLUDE_PREFIXES = (".mc-sync-staging", ".mc-sync-rollback", ".mc-backup-", ".mc-host-shared")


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
                        level_name = v.strip()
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


def verify_tar_backup(archive_path: str | Path) -> tuple[bool, str]:
    """Verify .tar.gz backup using its .sha256 sidecar and full tar readability."""
    archive = Path(archive_path)
    checksum_file = Path(f"{archive}.sha256")
    if not archive.is_file() or archive.stat().st_size <= 0:
        return False, f"Backup archive missing or empty: {archive}"
    if not checksum_file.is_file() or checksum_file.stat().st_size <= 0:
        return False, f"Checksum sidecar missing or empty: {checksum_file}"
    if archive.is_symlink() or checksum_file.is_symlink():
        return False, "Refusing symlinked backup archive or checksum"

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
        with tarfile.open(archive, "r:gz") as tf:
            for member in tf:
                _ = member.name
        return True, "Verified"
    except Exception as e:
        return False, f"Backup verification failed: {e}"


def create_verified_tar_backup(
    server_dir: str | Path,
    backup_dir: str | Path,
    keep: int = 10,
    progress_cb: Optional[Callable[[int, str], None]] = None,
) -> Path:
    """Create a verified minecraft-server-YYYY-MM-DD_HH-MM-SS.tar.gz + .sha256 backup."""
    server_path = Path(server_dir).expanduser().resolve()
    backup_path = Path(backup_dir).expanduser().resolve()
    if not server_path.is_dir():
        raise RuntimeError(f"Server directory not found: {server_path}")
    backup_path.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    name = f"{TAR_BACKUP_PREFIX}{timestamp}{TAR_BACKUP_SUFFIX}"
    final_archive = backup_path / name
    final_checksum = backup_path / f"{name}.sha256"
    if final_archive.exists() or final_checksum.exists():
        suffix = 1
        while (backup_path / f"{TAR_BACKUP_PREFIX}{timestamp}_{suffix}{TAR_BACKUP_SUFFIX}").exists():
            suffix += 1
        name = f"{TAR_BACKUP_PREFIX}{timestamp}_{suffix}{TAR_BACKUP_SUFFIX}"
        final_archive = backup_path / name
        final_checksum = backup_path / f"{name}.sha256"

    stage_dir = Path(tempfile.mkdtemp(prefix=".mcserver-backup-", dir=str(backup_path)))
    stage_archive = stage_dir / name
    stage_checksum = stage_dir / f"{name}.sha256"

    files_to_pack: list[tuple[Path, str]] = []
    for root, dirs, files in os.walk(server_path, topdown=True, followlinks=False):
        root_p = Path(root)
        rel_root = root_p.relative_to(server_path)
        dirs[:] = [
            d for d in sorted(dirs)
            if not (root_p / d).is_symlink() and not _tar_exclude_filter(rel_root.parts + (d,))
        ]
        for fn in sorted(files):
            fp = root_p / fn
            if fp.is_symlink() or not fp.is_file():
                continue
            rel = fp.relative_to(server_path)
            if _tar_exclude_filter(rel.parts):
                continue
            files_to_pack.append((fp, f"./{rel.as_posix()}"))

    if not files_to_pack:
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise RuntimeError(f"No server files found to back up in {server_path}")

    try:
        total = len(files_to_pack)
        with tarfile.open(stage_archive, "w:gz", compresslevel=6) as tf:
            for idx, (fp, arcname) in enumerate(files_to_pack, 1):
                tf.add(fp, arcname=arcname, recursive=False)
                if progress_cb is not None and (idx % 25 == 0 or idx == total):
                    progress_cb(int((idx / total) * 80), f"Archiving {idx}/{total} files...")

        if progress_cb is not None:
            progress_cb(85, "Computing SHA-256 checksum...")
        digest = sha256_file(stage_archive)
        stage_checksum.write_text(f"{digest}  {name}\n", encoding="utf-8")

        if progress_cb is not None:
            progress_cb(92, "Verifying archive integrity...")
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
        prune_tar_backups(backup_path, keep=keep)
        if progress_cb is not None:
            progress_cb(100, f"Verified backup created: {final_archive.name}")
        return final_archive
    except Exception:
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise


def prune_tar_backups(backup_dir: str | Path, keep: int = 10) -> None:
    backup_path = Path(backup_dir).expanduser()
    if not backup_path.is_dir():
        return
    keep = max(1, int(keep))
    archives = sorted(backup_path.glob(f"{TAR_BACKUP_PREFIX}*{TAR_BACKUP_SUFFIX}"))
    if len(archives) <= keep:
        return
    kept = 0
    for archive in reversed(archives):
        if not archive.is_file():
            continue
        ok, _ = verify_tar_backup(archive)
        if not ok:
            continue
        if kept < keep:
            kept += 1
            continue
        archive.unlink(missing_ok=True)
        Path(f"{archive}.sha256").unlink(missing_ok=True)


def list_tar_backups(backup_dir: str | Path) -> List[Dict[str, Any]]:
    p = Path(backup_dir).expanduser()
    if not p.is_dir():
        return []
    archives = sorted(p.glob(f"{TAR_BACKUP_PREFIX}*{TAR_BACKUP_SUFFIX}"), key=lambda x: x.stat().st_mtime, reverse=True)
    out: List[Dict[str, Any]] = []
    for a in archives:
        if not a.is_file():
            continue
        verified, reason = verify_tar_backup(a)
        out.append({
            "name": a.name,
            "path": str(a),
            "size_mb": round(a.stat().st_size / (1024 * 1024), 1),
            "mtime": a.stat().st_mtime,
            "time": datetime.fromtimestamp(a.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
            "verified": verified,
            "verify_msg": reason,
        })
    return out


def restore_tar_backup(
    archive_path: str | Path,
    server_dir: str | Path,
    progress_cb: Optional[Callable[[int, str], None]] = None,
) -> tuple[bool, str]:
    archive = Path(archive_path).expanduser().resolve()
    server_path = Path(server_dir).expanduser().resolve()
    ok, msg = verify_tar_backup(archive)
    if not ok:
        return False, msg

    stage_dir = Path(tempfile.mkdtemp(prefix=".mcserver-restore-", dir=str(server_path.parent)))
    rollback_dir = server_path.parent / f".mcserver-rollback-{int(time.time())}"
    try:
        if progress_cb is not None:
            progress_cb(20, "Extracting verified backup into staging...")
        with tarfile.open(archive, "r:gz") as tf:
            for member in tf.getmembers():
                rel = Path(member.name)
                if rel.is_absolute() or ".." in rel.parts:
                    return False, f"Unsafe path in backup archive: {member.name}"
                if member.issym() or member.islnk():
                    return False, f"Refusing link member in archive: {member.name}"
            try:
                tf.extractall(stage_dir, filter="data")
            except TypeError:
                tf.extractall(stage_dir)

        if progress_cb is not None:
            progress_cb(70, "Swapping staged server state...")
        if server_path.exists():
            # Keep machine-specific launch scripts if present
            for script_name in ("start.sh", "start.bat", "run.sh", "run.bat"):
                local_script = server_path / script_name
                staged_script = stage_dir / script_name
                if local_script.is_file() and not staged_script.exists():
                    shutil.copy2(local_script, staged_script)
            shutil.move(str(server_path), str(rollback_dir))
        shutil.move(str(stage_dir), str(server_path))
        if rollback_dir.exists():
            safe_rmtree(rollback_dir)
        if progress_cb is not None:
            progress_cb(100, "Backup restored and verified.")
        return True, f"Restored from {archive.name}"
    except Exception as e:
        if rollback_dir.exists() and not server_path.exists():
            try:
                shutil.move(str(rollback_dir), str(server_path))
            except Exception:
                pass
        shutil.rmtree(stage_dir, ignore_errors=True)
        return False, f"Restore failed: {e}"


def create_timestamped_backup(
    server_dir: str | Path,
    backup_dir: str | Path,
    keep: int = 5,
    progress_cb: Optional[Callable[[int, str], None]] = None,
) -> Optional[Path]:
    server_path = Path(server_dir)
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
            files_to_zip.extend([p for p in src.rglob("*") if p.is_file()])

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
    all_zips = list(backup_dir.glob("backup_*.zip"))
    zips = sorted(all_zips, key=lambda x: x.stat().st_mtime, reverse=True)
    if len(zips) > keep:
        for i in range(keep, len(zips)):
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
    def handle_remove_readonly(func, path_str, exc_info):
        try:
            os.chmod(path_str, stat.S_IWRITE)
            func(path_str)
        except Exception:
            pass

    for _attempt in range(5):
        try:
            if path.exists():
                shutil.rmtree(str(path), onerror=handle_remove_readonly)
            return
        except Exception:
            time.sleep(0.15)
    if path.exists():
        shutil.rmtree(str(path))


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
            stage = dst_path / f".copy-stage-{d}-{int(time.time())}"
            if stage.exists():
                safe_rmtree(stage)
            try:
                shutil.copytree(s, stage)
                if t.exists():
                    safe_rmtree(t)
                os.replace(stage, t)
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

    server_path = Path(server_dir)
    if not p.exists() or not p.is_file():
        return False
    try:
        cb = progress_cb if progress_cb is not None else (lambda *_: None)
        cb(10, "Reading backup archive...")
        world_dirs = get_world_dirs(server_path)
        with zipfile.ZipFile(p, "r") as zf:
            members = zf.namelist()
            world_members = [m for m in members if any(m.startswith(w + "/") for w in world_dirs)]
            if not world_members:
                return False
            for m in world_members:
                dest = (server_path / m).resolve()
                if dest != server_path and server_path not in dest.parents:
                    return False
            for w in world_dirs:
                target = server_path / w
                if target.exists():
                    safe_rmtree(target)
            cb(40, "Extracting backup...")
            zf.extractall(server_path, members=world_members)
        cb(100, "Backup restored.")
        return True
    except Exception:
        return False
