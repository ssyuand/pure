#!/usr/bin/env python3
"""Atomic binary/config installer with fsync and health-gated auto-rollback.

Zero external dependencies (Python 3 stdlib only).

Invariants:
  1. Stages candidate in the destination's directory (same filesystem) with
     explicit mode before rename, fsyncs temp file and parent directory.
  2. Refuses symlink destinations (lstat + O_NOFOLLOW) and non-regular files.
  3. Snapshots any pre-existing target to a same-dir rollback backup (fsynced)
     before swapping; first-time installs unlink the target on rollback.
  4. Runs optional --check shell command in its own process group with a
     bounded --timeout (ATOMIC_INSTALL_DST set to destination path).
  5. On swap error, check failure, or check timeout, atomically rolls back,
     verifies restored digest + mode, cleans up staging files, prints
     diagnostics to stderr, and exits non-zero. If rollback fails, preserves
     the backup file and exits 3.
  6. Never silently swallows errors.
"""

from __future__ import annotations

import argparse
import hashlib
import math
import os
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path


def _fsync_dir(directory: Path) -> None:
    fd = os.open(str(directory), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _sha256_file(path: Path) -> tuple[str, int]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    try:
        h = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
        return h.hexdigest(), total
    finally:
        os.close(fd)


def _copy_to_temp(
    src_fd: int,
    parent: Path,
    prefix: str,
    suffix: str,
    mode: int,
) -> tuple[Path, str]:
    tmp_fd, tmp_name = tempfile.mkstemp(dir=str(parent), prefix=prefix, suffix=suffix)
    tmp_path = Path(tmp_name)
    closed = False
    try:
        os.fchmod(tmp_fd, mode)
        h = hashlib.sha256()
        with os.fdopen(tmp_fd, "wb") as out_fh:
            closed = True
            while True:
                chunk = os.read(src_fd, 65536)
                if not chunk:
                    break
                out_fh.write(chunk)
                h.update(chunk)
            out_fh.flush()
            os.fsync(out_fh.fileno())
        return tmp_path, h.hexdigest()
    except Exception:
        if not closed:
            os.close(tmp_fd)
        _safe_unlink(tmp_path)
        raise


def _safe_unlink(path: Path | None) -> None:
    if path is None:
        return
    try:
        path.unlink()
    except FileNotFoundError:
        return
    except OSError as exc:
        print(f"WARN: failed to remove temporary file {path}: {exc}", file=sys.stderr)


def _parse_mode(raw: str) -> int:
    s = raw.strip()
    if s.startswith(("0o", "0O")):
        s = s[2:]
    if not s or any(ch not in "01234567" for ch in s):
        raise ValueError(f"invalid octal mode: {raw!r}")
    mode = int(s, 8)
    if mode < 0 or mode > 0o7777:
        raise ValueError(f"mode out of range: {raw!r}")
    return mode


def _parse_timeout(raw: str) -> float:
    try:
        val = float(raw)
    except ValueError as exc:
        raise ValueError(f"invalid timeout: {raw!r}") from exc
    if not math.isfinite(val) or val <= 0:
        raise ValueError(f"timeout must be finite and > 0, got {raw!r}")
    return val


def _run_health_check(cmd: str, dst: Path, timeout_s: float) -> tuple[bool, str]:
    env = os.environ.copy()
    env["ATOMIC_INSTALL_DST"] = str(dst)
    proc = subprocess.Popen(
        ["/bin/sh", "-c", cmd],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        start_new_session=True,
    )
    try:
        out, err = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError as exc:
            print(f"WARN: killpg failed for check pid {proc.pid}: {exc}", file=sys.stderr)
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            print(f"WARN: timed-out check pid {proc.pid} did not reap within 2s", file=sys.stderr)
        finally:
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()
        return False, f"health check timeout after {timeout_s:g}s"
    if proc.returncode == 0:
        return True, "ok"
    detail = (err or out or "").strip().splitlines()
    tail = f" ({detail[-1][:160]})" if detail else ""
    return False, f"health check exited {proc.returncode}{tail}"


def _rollback(
    dst: Path,
    bak_path: Path | None,
    existed: bool,
    old_digest: str | None,
    old_mode: int | None,
) -> bool:
    """Restore previous target (or unlink first-time install). Returns True if verified."""
    try:
        if existed:
            if bak_path is None or not bak_path.exists():
                print(f"CRITICAL: rollback failed for {dst}: backup missing", file=sys.stderr)
                return False
            os.replace(bak_path, dst)
            _fsync_dir(dst.parent)
            st = os.lstat(dst)
            if not stat.S_ISREG(st.st_mode):
                print(f"CRITICAL: rollback verification failed for {dst}: not a regular file", file=sys.stderr)
                return False
            restored_mode = stat.S_IMODE(st.st_mode)
            if old_mode is not None and restored_mode != old_mode:
                print(
                    f"CRITICAL: rollback verification failed for {dst}: mode {oct(restored_mode)} != {oct(old_mode)}",
                    file=sys.stderr,
                )
                return False
            if old_digest is not None:
                restored_digest, _ = _sha256_file(dst)
                if restored_digest != old_digest:
                    print(
                        f"CRITICAL: rollback verification failed for {dst}: digest mismatch",
                        file=sys.stderr,
                    )
                    return False
            return True
        else:
            try:
                dst.unlink()
            except FileNotFoundError:
                pass
            _fsync_dir(dst.parent)
            if dst.exists() or dst.is_symlink():
                print(f"CRITICAL: rollback verification failed for {dst}: file still exists", file=sys.stderr)
                return False
            return True
    except OSError as exc:
        bak_note = f"; backup preserved at {bak_path}" if bak_path is not None else ""
        print(f"CRITICAL: rollback failed for {dst}: {exc}{bak_note}", file=sys.stderr)
        return False


def atomic_install(
    src: Path,
    dst: Path,
    *,
    mode: int | None = None,
    check_cmd: str | None = None,
    timeout_s: float = 30.0,
) -> int:
    # 1. Validate source (regular, readable file; O_NONBLOCK prevents hanging on FIFOs).
    try:
        src_fd = os.open(str(src), os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except OSError as exc:
        print(f"ERROR: cannot open source {src}: {exc}", file=sys.stderr)
        return 1

    stage_path: Path | None = None
    bak_path: Path | None = None
    swapped = False
    existed = False
    old_mode: int | None = None
    old_digest: str | None = None

    try:
        src_st = os.fstat(src_fd)
        if not stat.S_ISREG(src_st.st_mode):
            print(f"ERROR: source is not a regular file: {src}", file=sys.stderr)
            return 1

        # 2. Inspect destination without following symlinks.
        dst_parent = dst.parent
        try:
            old_st = os.lstat(dst)
            if stat.S_ISLNK(old_st.st_mode):
                print(f"ERROR: refusing symlink destination: {dst}", file=sys.stderr)
                return 1
            if not stat.S_ISREG(old_st.st_mode):
                print(f"ERROR: destination is not a regular file: {dst}", file=sys.stderr)
                return 1
            existed = True
            old_mode = stat.S_IMODE(old_st.st_mode)
        except FileNotFoundError:
            existed = False

        if dst_parent.exists() and not dst_parent.is_dir():
            print(f"ERROR: destination parent is not a directory: {dst_parent}", file=sys.stderr)
            return 1
        dst_parent.mkdir(parents=True, exist_ok=True)

        target_mode = mode if mode is not None else (old_mode if existed and old_mode is not None else stat.S_IMODE(src_st.st_mode))

        # 3. Stage candidate in destination directory with fsync.
        stage_path, _ = _copy_to_temp(
            src_fd,
            dst_parent,
            prefix=f".{dst.name}.",
            suffix=".stage",
            mode=target_mode,
        )

        # 4. Snapshot existing target via O_NOFOLLOW into same-dir rollback backup.
        if existed:
            nofollow = getattr(os, "O_NOFOLLOW", 0)
            try:
                old_fd = os.open(str(dst), os.O_RDONLY | nofollow)
            except OSError as exc:
                print(f"ERROR: refusing/cannot snapshot destination {dst}: {exc}", file=sys.stderr)
                return 1
            try:
                cur_st = os.fstat(old_fd)
                if not stat.S_ISREG(cur_st.st_mode):
                    print(f"ERROR: destination changed to non-regular file: {dst}", file=sys.stderr)
                    return 1
                old_mode = stat.S_IMODE(cur_st.st_mode)
                bak_path, old_digest = _copy_to_temp(
                    old_fd,
                    dst_parent,
                    prefix=f".{dst.name}.",
                    suffix=".rollback",
                    mode=old_mode,
                )
            finally:
                os.close(old_fd)
            _fsync_dir(dst_parent)

        # 5. Re-check destination state immediately before rename.
        try:
            pre_st = os.lstat(dst)
            if stat.S_ISLNK(pre_st.st_mode):
                print(f"ERROR: destination became a symlink before swap: {dst}", file=sys.stderr)
                return 1
            if not stat.S_ISREG(pre_st.st_mode):
                print(f"ERROR: destination became non-regular before swap: {dst}", file=sys.stderr)
                return 1
            if not existed:
                print(f"ERROR: destination appeared concurrently before first-time install: {dst}", file=sys.stderr)
                return 1
        except FileNotFoundError:
            pass

        # 6. Atomic swap + parent dir fsync.
        os.replace(stage_path, dst)
        stage_path = None
        swapped = True
        _fsync_dir(dst_parent)

        # 7. Optional health check with bounded timeout and process-group kill.
        check_status = "none"
        if check_cmd:
            ok, reason = _run_health_check(check_cmd, dst, timeout_s)
            if not ok:
                rb_ok = _rollback(dst, bak_path, existed, old_digest, old_mode)
                if rb_ok:
                    bak_path = None  # consumed by os.replace (or none existed)
                    print(f"ERROR: {reason}; rollback complete for {dst}", file=sys.stderr)
                    return 1
                return 3
            check_status = "ok"

        # 8. Commit point: health check passed (or none requested). Never roll back past here.
        swapped = False
        if bak_path is not None:
            _safe_unlink(bak_path)
            bak_path = None
            try:
                _fsync_dir(dst_parent)
            except OSError as exc:
                print(f"WARN: post-commit dir fsync failed for {dst_parent}: {exc}", file=sys.stderr)

        print(
            f"ATOMIC_INSTALL_OK dst={dst} mode={target_mode:04o} "
            f"replaced={str(existed).lower()} check={check_status}"
        )
        return 0
    except Exception as exc:
        if swapped:
            rb_ok = _rollback(dst, bak_path, existed, old_digest, old_mode)
            if rb_ok:
                bak_path = None
                print(f"ERROR: post-swap failure ({exc}); rollback complete for {dst}", file=sys.stderr)
                return 1
            return 3
        print(f"ERROR: atomic install failed for {dst}: {exc}", file=sys.stderr)
        return 1
    finally:
        os.close(src_fd)
        _safe_unlink(stage_path)
        if not swapped:
            _safe_unlink(bak_path)


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Atomically install a file with fsync and health-gated auto-rollback."
    )
    p.add_argument("--src", required=True, help="Source regular file")
    p.add_argument("--dst", required=True, help="Destination path (symlinks refused)")
    p.add_argument("--mode", help="Explicit octal mode (default: preserve dst or src mode)")
    p.add_argument("--check", help="Shell health check run after swap (ATOMIC_INSTALL_DST set)")
    p.add_argument("--timeout", default="30", help="Health check timeout in seconds (> 0, default 30)")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        mode = _parse_mode(args.mode) if args.mode is not None else None
        timeout_s = _parse_timeout(args.timeout)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return atomic_install(
        Path(args.src),
        Path(args.dst),
        mode=mode,
        check_cmd=args.check,
        timeout_s=timeout_s,
    )


if __name__ == "__main__":
    raise SystemExit(main())
