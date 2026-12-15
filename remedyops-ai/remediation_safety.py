"""Sandbox-only verified restoration after a failed remediation check.

Never invoke this module against production hosts or arbitrary remote paths.
"""

import hashlib
import hmac
import logging
import os
from pathlib import Path
import stat
import tempfile


def restore_backup_after_verification_failure(
    target: Path, backup: Path, expected_before_hash: str
) -> str:
    """Restore known-good bytes or return an explicit failure status.

    Uses a same-directory temporary file and atomic rename to avoid leaving a
    partially restored file. A successful return means the resulting bytes
    matched the recorded SHA-256 at the time of verification, not that a
    broader service health check passed.
    """
    temp_path = None
    try:
        if target.is_symlink() or backup.is_symlink() or not target.is_file():
            return "rollback_failed"
        if not isinstance(expected_before_hash, str) or not expected_before_hash.isascii():
            return "rollback_failed"
        if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_NONBLOCK"):
            return "rollback_failed"

        original = target.stat(follow_symlinks=False)
        if not stat.S_ISREG(original.st_mode):
            return "rollback_failed"
        original_mode = stat.S_IMODE(original.st_mode)
        fd, name = tempfile.mkstemp(prefix=".remedyops-restore-", dir=target.parent)
        temp_path = Path(name)
        with os.fdopen(fd, "wb") as stream:
            digest = hashlib.sha256()
            backup_fd = os.open(
                backup, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                | getattr(os, "O_CLOEXEC", 0)
            )
            with os.fdopen(backup_fd, "rb") as source:
                metadata = os.fstat(source.fileno())
                if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                    return "rollback_failed"
                remaining = metadata.st_size
                while remaining:
                    chunk = source.read(min(1024 * 1024, remaining))
                    if not chunk:
                        return "rollback_failed"
                    remaining -= len(chunk)
                    digest.update(chunk)
                    stream.write(chunk)
                # Never copy beyond the initially observed size, even if the
                # backup grows continuously during restoration.
                if source.read(1):
                    return "rollback_failed"
                after = os.fstat(source.fileno())
                if (metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns) != (
                    after.st_size, after.st_mtime_ns, after.st_ctime_ns
                ):
                    return "rollback_failed"
            if not hmac.compare_digest(digest.hexdigest(), expected_before_hash):
                return "rollback_failed"
            stream.flush()
            # Keep unverified backup bytes private until validation succeeds.
            temporary = os.fstat(stream.fileno())
            if (temporary.st_uid, temporary.st_gid) != (original.st_uid, original.st_gid):
                os.fchown(stream.fileno(), original.st_uid, original.st_gid)
            os.fchmod(stream.fileno(), original_mode)
            restored = os.fstat(stream.fileno())
            if (restored.st_uid, restored.st_gid, stat.S_IMODE(restored.st_mode)) != (
                original.st_uid, original.st_gid, original_mode
            ):
                return "rollback_failed"
            os.fsync(stream.fileno())
        os.replace(temp_path, target)
        temp_path = None
        if not verify_restored_bytes(target, expected_before_hash):
            return "rollback_failed"
        return "verification_failed_rolled_back"
    except (OSError, ValueError):
        return "rollback_failed"
    finally:
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                # Preserve the failure status and surface the need for cleanup.
                # Do not log paths or backup contents.
                logging.getLogger(__name__).error(
                    "Rollback temporary file cleanup failed; manual cleanup required"
                )


def verify_restored_bytes(target: Path, expected_sha256: str) -> bool:
    """Verify rollback bytes after replacement; fail closed on read errors.

    A matching digest proves only the observed file bytes, not application
    health or durability of unrelated state.
    """
    # Validate the opened inode, not a path inspected before opening it.
    # O_NOFOLLOW prevents final-component symlink swaps between checks.
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_NONBLOCK"):
        return False
    fd = None
    try:
        # A FIFO can block in open() before fstat() rejects its type.
        fd = os.open(
            target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            | getattr(os, "O_CLOEXEC", 0)
        )
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            return False
        before = (metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns)
        digest = hashlib.sha256()
        with os.fdopen(fd, "rb", closefd=False) as stream:
            remaining = metadata.st_size
            while remaining:
                chunk = stream.read(min(1024 * 1024, remaining))
                if not chunk:
                    return False
                remaining -= len(chunk)
                digest.update(chunk)
            if stream.read(1):
                return False
        after_metadata = os.fstat(fd)
        after = (after_metadata.st_dev, after_metadata.st_ino, after_metadata.st_size, after_metadata.st_mtime_ns, after_metadata.st_ctime_ns)
        if before != after:
            return False
        # The opened inode may no longer be the file at the requested path.
        # Reject a path replaced during hashing (best-effort; not a lock).
        path_metadata = os.stat(target, follow_symlinks=False)
        if not stat.S_ISREG(path_metadata.st_mode) or (
            path_metadata.st_dev, path_metadata.st_ino
        ) != (after_metadata.st_dev, after_metadata.st_ino):
            return False
        return hmac.compare_digest(digest.hexdigest(), expected_sha256)
    except (OSError, ValueError, TypeError):
        return False
    finally:
        if fd is not None:
            os.close(fd)
