"""Unit tests for sandbox-only verified rollback. No remote connections."""
import hashlib

import remediation_safety as safety


def digest(data):
    return hashlib.sha256(data).hexdigest()


def make_files(tmp_path):
    target = tmp_path / "config.conf"
    backup = tmp_path / "backup.bin"
    target.write_bytes(b"changed=yes\n")
    backup.write_bytes(b"changed=no\n")
    return target, backup


def test_verified_restoration(tmp_path):
    target, backup = make_files(tmp_path)
    target.chmod(0o640)
    result = safety.restore_backup_after_verification_failure(
        target, backup, digest(backup.read_bytes())
    )
    assert result == "verification_failed_rolled_back"
    assert target.read_bytes() == b"changed=no\n"
    assert (target.stat().st_mode & 0o777) == 0o640


def test_corrupted_backup_does_not_modify_target(tmp_path):
    target, backup = make_files(tmp_path)
    result = safety.restore_backup_after_verification_failure(target, backup, digest(b"other"))
    assert result == "rollback_failed"
    assert target.read_bytes() == b"changed=yes\n"


def test_missing_backup_returns_failure(tmp_path):
    target, backup = make_files(tmp_path)
    backup.unlink()
    assert safety.restore_backup_after_verification_failure(target, backup, digest(b"changed=no\n")) == "rollback_failed"


def test_symlink_target_is_rejected(tmp_path):
    target, backup = make_files(tmp_path)
    linked = tmp_path / "linked.conf"
    linked.symlink_to(target)
    assert safety.restore_backup_after_verification_failure(linked, backup, digest(backup.read_bytes())) == "rollback_failed"
    assert target.read_bytes() == b"changed=yes\n"


def test_failed_atomic_replace_reports_failure_and_cleans_temp(tmp_path, monkeypatch):
    target, backup = make_files(tmp_path)
    def fail_replace(*_args):
        raise OSError("simulated failure")
    monkeypatch.setattr(safety.os, "replace", fail_replace)
    result = safety.restore_backup_after_verification_failure(target, backup, digest(backup.read_bytes()))
    assert result == "rollback_failed"
    assert target.read_bytes() == b"changed=yes\n"
    assert list(tmp_path.glob(".remedyops-restore-*")) == []


def test_automatic_restore_rejects_failed_postwrite_verification(tmp_path, monkeypatch):
    target, backup = make_files(tmp_path)
    expected = digest(backup.read_bytes())
    observed = []

    def reject(path, expected_hash):
        observed.append((path, expected_hash, path.read_bytes()))
        return False

    monkeypatch.setattr(safety, "verify_restored_bytes", reject)
    result = safety.restore_backup_after_verification_failure(target, backup, expected)
    assert result == "rollback_failed"
    assert observed == [(target, expected, b"changed=no\n")]
    assert list(tmp_path.glob(".remedyops-restore-*")) == []


def test_backup_hardlink_rejected(tmp_path):
    target, backup = make_files(tmp_path)
    import os
    os.link(backup, tmp_path / "alias.bin")
    assert safety.restore_backup_after_verification_failure(
        target, backup, digest(b"changed=no\n")
    ) == "rollback_failed"
    assert target.read_bytes() == b"changed=yes\n"
    assert not list(tmp_path.glob(".remedyops-restore-*"))


def test_backup_fifo_rejected_without_blocking(tmp_path):
    import os
    import subprocess
    import sys
    from pathlib import Path
    target, backup = make_files(tmp_path)
    backup.unlink()
    os.mkfifo(backup)
    code = (
        "from pathlib import Path; import sys; "
        "from remediation_safety import restore_backup_after_verification_failure as restore; "
        "assert restore(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]) == 'rollback_failed'"
    )
    subprocess.run(
        [sys.executable, "-c", code, str(target), str(backup), digest(b"changed=no\n")],
        cwd=Path(safety.__file__).parent, timeout=5, check=True,
    )
    assert target.read_bytes() == b"changed=yes\n"
    assert not list(tmp_path.glob(".remedyops-restore-*"))


def test_unverified_restore_temp_stays_private(tmp_path, monkeypatch):
    target, backup = make_files(tmp_path)
    target.chmod(0o644)
    real_open = safety.os.open
    observed = []

    def inspect_open(path, *args, **kwargs):
        if path == backup:
            temps = list(tmp_path.glob(".remedyops-restore-*"))
            assert len(temps) == 1
            observed.append(temps[0].stat().st_mode & 0o777)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(safety.os, "open", inspect_open)
    assert safety.restore_backup_after_verification_failure(
        target, backup, digest(b"wrong")
    ) == "rollback_failed"
    assert observed == [0o600]
    assert target.read_bytes() == b"changed=yes\n"
    assert not list(tmp_path.glob(".remedyops-restore-*"))


def test_cleanup_failure_preserves_rollback_failure(tmp_path, monkeypatch, caplog):
    target, backup = make_files(tmp_path)
    from pathlib import Path
    real_unlink = Path.unlink

    def fail_temp_unlink(path, *args, **kwargs):
        if path.name.startswith(".remedyops-restore-"):
            raise PermissionError("simulated cleanup failure")
        return real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", fail_temp_unlink)
    try:
        result = safety.restore_backup_after_verification_failure(
            target, backup, digest(b"wrong")
        )
        assert result == "rollback_failed"
        assert target.read_bytes() == b"changed=yes\n"
        temps = list(tmp_path.glob(".remedyops-restore-*"))
        assert len(temps) == 1
        assert temps[0].stat().st_mode & 0o777 == 0o600
        assert "manual cleanup required" in caplog.text
    finally:
        for path in tmp_path.glob(".remedyops-restore-*"):
            real_unlink(path)


def test_growing_backup_does_not_expand_restore_temp(tmp_path, monkeypatch):
    target, backup = make_files(tmp_path)
    expected = digest(backup.read_bytes())
    initial_size = backup.stat().st_size
    real_fstat = safety.os.fstat
    backup_inode = backup.stat().st_ino
    grown = False

    def grow_after_stat(fd):
        nonlocal grown
        metadata = real_fstat(fd)
        if metadata.st_ino == backup_inode and not grown:
            grown = True
            with backup.open("ab") as stream:
                stream.write(b"x" * 4096)
        return metadata

    real_unlink = safety.Path.unlink
    observed = []

    def inspect_cleanup(path, *args, **kwargs):
        if path.name.startswith(".remedyops-restore-"):
            observed.append(path.stat().st_size)
        return real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(safety.os, "fstat", grow_after_stat)
    monkeypatch.setattr(safety.Path, "unlink", inspect_cleanup)
    assert safety.restore_backup_after_verification_failure(
        target, backup, expected
    ) == "rollback_failed"
    assert grown
    assert observed == [initial_size]
    assert target.read_bytes() == b"changed=yes\n"
    assert not list(tmp_path.glob(".remedyops-restore-*"))


def test_restore_fsync_enospc_preserves_target(tmp_path, monkeypatch):
    import errno

    target, backup = make_files(tmp_path)
    expected = digest(backup.read_bytes())
    calls = []

    def fail_fsync(fd):
        calls.append(fd)
        raise OSError(errno.ENOSPC, "simulated disk full")

    monkeypatch.setattr(safety.os, "fsync", fail_fsync)
    assert safety.restore_backup_after_verification_failure(
        target, backup, expected
    ) == "rollback_failed"
    assert len(calls) == 1
    assert target.read_bytes() == b"changed=yes\n"
    assert not list(tmp_path.glob(".remedyops-restore-*"))


def test_postwrite_verification_bounds_reads_on_growth(tmp_path, monkeypatch):
    target, _ = make_files(tmp_path)
    expected = digest(target.read_bytes())
    initial_size = target.stat().st_size
    real_fstat = safety.os.fstat
    real_sha256 = safety.hashlib.sha256
    observed = []
    grown = False

    class TrackingDigest:
        def __init__(self):
            self.inner = real_sha256()

        def update(self, chunk):
            observed.append(len(chunk))
            self.inner.update(chunk)

        def hexdigest(self):
            return self.inner.hexdigest()

    def grow_after_stat(fd):
        nonlocal grown
        metadata = real_fstat(fd)
        if not grown:
            grown = True
            with target.open("ab") as stream:
                stream.write(b"x" * 4096)
        return metadata

    monkeypatch.setattr(safety.os, "fstat", grow_after_stat)
    monkeypatch.setattr(safety.hashlib, "sha256", TrackingDigest)
    assert not safety.verify_restored_bytes(target, expected)
    assert grown
    assert sum(observed) == initial_size


def test_restore_preserves_owner_and_mode(tmp_path):
    target, backup = make_files(tmp_path)
    target.chmod(0o640)
    before = target.stat()
    assert safety.restore_backup_after_verification_failure(
        target, backup, digest(backup.read_bytes())
    ) == "verification_failed_rolled_back"
    after = target.stat()
    assert (after.st_uid, after.st_gid, after.st_mode) == (
        before.st_uid, before.st_gid, before.st_mode
    )


def test_restore_chown_failure_preserves_target(tmp_path, monkeypatch):
    target, backup = make_files(tmp_path)
    real_fstat = safety.os.fstat
    real_mkstemp = safety.tempfile.mkstemp
    temporary_identity = None
    calls = []

    def track_restore_temp(*args, **kwargs):
        nonlocal temporary_identity
        fd, name = real_mkstemp(*args, **kwargs)
        metadata = real_fstat(fd)
        temporary_identity = (metadata.st_dev, metadata.st_ino)
        return fd, name

    class DifferentOwner:
        def __init__(self, metadata):
            self.metadata = metadata
            self.st_uid = metadata.st_uid + 1

        def __getattr__(self, name):
            return getattr(self.metadata, name)

    def different_owner(fd):
        metadata = real_fstat(fd)
        if (metadata.st_dev, metadata.st_ino) == temporary_identity:
            return DifferentOwner(metadata)
        return metadata

    def reject_chown(*args):
        calls.append(args)
        raise PermissionError("simulated ownership failure")

    monkeypatch.setattr(safety.tempfile, "mkstemp", track_restore_temp)
    monkeypatch.setattr(safety.os, "fstat", different_owner)
    monkeypatch.setattr(safety.os, "fchown", reject_chown)
    assert safety.restore_backup_after_verification_failure(
        target, backup, digest(backup.read_bytes())
    ) == "rollback_failed"
    assert len(calls) == 1
    assert target.read_bytes() == b"changed=yes\n"
    assert not list(tmp_path.glob(".remedyops-restore-*"))
