"""pure_lib.py — shared zero-dependency stdlib primitives for coo/debian tools.

Provides:
  - flock_guard      : cross-process exclusive file locking via fcntl.flock
  - atomic_write_0600: mkstemp + fsync + os.replace private atomic file write
  - redact           : unified secret/token/key/webhook redaction
  - run_cmd          : process-group-safe subprocess execution with hard timeout kill
  - rotate_jsonl     : bounded line/byte rotation for append-only JSONL logs
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import os
import re
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Iterable, Iterator, Sequence

_PEM_BEGIN = "-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----"
_PEM_END = "-----END " + r"[A-Z0-9 ]*PRIVATE KEY-----"

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # 1. PEM private keys (single-line or multi-line)
    (
        re.compile(f"{_PEM_BEGIN}.*?{_PEM_END}", re.DOTALL),
        "[REDACTED:PRIVATE_KEY]",
    ),
    # 2. Discord webhooks & interaction callback tokens
    (
        re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\S+"),
        "[REDACTED:DISCORD_WEBHOOK]",
    ),
    (
        re.compile(r"/interactions/\d+/[^/\s]+/callback"),
        "/interactions/[ID]/[REDACTED]/callback",
    ),
    # 3. Discord Bot auth headers & raw Discord bot token shape
    (
        re.compile(r"\bBot\s+[A-Za-z0-9._-]{20,}"),
        "Bot [REDACTED:TOKEN]",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9_-])[MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}(?![A-Za-z0-9_-])"
        ),
        "[REDACTED:DISCORD_TOKEN]",
    ),
    # 4. Provider API keys & tokens (Google/Gemini, OpenAI, GitHub, AWS, Slack, Bearer)
    (
        re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{20,}(?![A-Za-z0-9_-])"),
        "[REDACTED:GEMINI_KEY]",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_-])AQ\.[0-9A-Za-z_-]{30,}(?![A-Za-z0-9_-])"),
        "[REDACTED:GOOGLE_KEY]",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])"),
        "[REDACTED:API_KEY]",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9_-])"
        ),
        "[REDACTED:GITHUB_TOKEN]",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])"),
        "[REDACTED:AWS_KEY]",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9_-])"),
        "[REDACTED:SLACK_TOKEN]",
    ),
    (
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{16,}"),
        "Bearer [REDACTED:TOKEN]",
    ),
    # 5. Sensitive URL query parameters (?key=..., &token=..., etc.)
    (
        re.compile(r"(?i)([?&](?:api[_-]?key|key|token|secret)=)(?!\[REDACTED\b)[^&\s'\"]+"),
        r"\1[REDACTED]",
    ),
    # 6. Generic & prefixed key=value / key: value assignments (e.g. DISCORD_BOT_TOKEN=..., DB_PASSWORD=...)
    (
        re.compile(
            r"(?i)(?<![A-Za-z0-9])"
            r"([A-Za-z0-9_-]*(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|webhook(?:[_-]?url)?))"
            r"(\s*[:=]\s*)"
            r"(['\"]?)(?!\[REDACTED\b)([^\s'\",;]{8,})\3"
        ),
        r"\1\2[REDACTED]",
    ),
]


def redact(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Strip known secret/token/key/webhook patterns and registered literals."""
    result = str(text or "")
    for sec in extra_secrets:
        s = str(sec or "").strip()
        if len(s) >= 8 and s in result:
            result = result.replace(s, "[REDACTED]")
    for pattern, repl in _SECRET_PATTERNS:
        result = pattern.sub(repl, result)
    return result


@contextlib.contextmanager
def flock_guard(lock_path: Path | str, *, blocking: bool = True) -> Iterator[bool]:
    """Acquire an exclusive fcntl.flock on lock_path (0600).

    Yields True when the lock is acquired, or False when blocking=False and
    another process already holds the lock.
    """
    p = Path(lock_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(p), os.O_CREAT | os.O_RDWR | nofollow, 0o600)
    acquired = False
    try:
        os.fchmod(fd, 0o600)
        flags = fcntl.LOCK_EX if blocking else (fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            fcntl.flock(fd, flags)
            acquired = True
        except BlockingIOError:
            acquired = False
        yield acquired
    finally:
        if acquired:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


def atomic_write_0600(path: Path | str, content: str | bytes, mode: int = 0o600) -> None:
    """Atomically write bytes or UTF-8 text to path with fsync and private permissions."""
    p = Path(path)
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        st = None
    if st is not None and stat.S_ISLNK(st.st_mode):
        raise OSError(errno.ELOOP, f"refusing symlink destination: {p}")
    p.parent.mkdir(parents=True, exist_ok=True)
    payload = content.encode("utf-8") if isinstance(content, str) else bytes(content)
    fd, tmp_name = tempfile.mkstemp(dir=str(p.parent), prefix=f".{p.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    fd_adopted = False
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fd_adopted = True
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, p)
        os.chmod(p, mode)
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        dir_fd = os.open(str(p.parent), dir_flags)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception:
        if not fd_adopted:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def run_cmd(
    cmd: str | Sequence[str],
    *,
    timeout_s: float = 10.0,
    shell: bool = False,
    env: dict[str, str] | None = None,
    cwd: str | Path | None = None,
) -> tuple[int, str, str]:
    """Run a subprocess in its own session and kill the entire process group on timeout."""
    if shell:
        argv: list[str] = ["/bin/sh", "-c", str(cmd)]
    elif isinstance(cmd, str):
        argv = shlex.split(cmd)
    else:
        argv = [str(part) for part in cmd]

    proc = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        cwd=str(cwd) if cwd is not None else None,
        start_new_session=True,
    )
    try:
        out, err = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass
        finally:
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
            if proc.stderr is not None:
                try:
                    proc.stderr.close()
                except OSError:
                    pass
        raise
    return proc.returncode, (out or "").strip(), (err or "").strip()


def rotate_jsonl(
    path: Path | str,
    *,
    keep_lines: int = 1000,
    max_bytes: int = 512 * 1024,
    mode: int = 0o600,
) -> bool:
    """Trim an append-only JSONL file to keep_lines when size exceeds max_bytes."""
    p = Path(path)
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(st.st_mode):
        raise OSError(errno.ELOOP, f"refusing symlink log file: {p}")
    if not stat.S_ISREG(st.st_mode):
        return False
    lock_path = p.with_name(f"{p.name}.lock")
    with flock_guard(lock_path, blocking=True):
        try:
            if p.stat().st_size <= max_bytes:
                return False
            lines = [ln for ln in p.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        except OSError:
            return False
        kept = lines[-max(1, int(keep_lines)) :]
        atomic_write_0600(p, ("\n".join(kept) + "\n") if kept else "", mode=mode)
    return True


def _run_selftest() -> int:
    import stat
    import time

    with tempfile.TemporaryDirectory(prefix="pure-lib-selftest-") as td:
        root = Path(td)

        # 1. atomic_write_0600 (positive + mode check)
        target = root / "secret.json"
        atomic_write_0600(target, '{"ok": true}\n')
        assert target.read_text(encoding="utf-8") == '{"ok": true}\n'
        assert stat.S_IMODE(target.stat().st_mode) == 0o600

        # 2. flock_guard (positive re-entry check via child process + negative non-blocking contention)
        lock_file = root / "test.lock"
        with flock_guard(lock_file, blocking=False) as got1:
            assert got1 is True
            rc_child, out_child, _ = run_cmd(
                [
                    sys.executable,
                    "-c",
                    (
                        f"import sys; sys.path.insert(0, {str(Path(__file__).resolve().parent)!r}); "
                        f"from pure_lib import flock_guard\n"
                        f"with flock_guard({str(lock_file)!r}, blocking=False) as got:\n"
                        f"    print('LOCKED' if got else 'CONTENDED')"
                    ),
                ],
                timeout_s=5.0,
            )
            assert rc_child == 0 and out_child == "CONTENDED", (rc_child, out_child)
        with flock_guard(lock_file, blocking=False) as got2:
            assert got2 is True

        # 3. redact (prefixed env vars, Google/Gemini, Discord webhook, Bot token, PEM, sk-)
        pem = "-----BEGIN " + "PRIVATE KEY-----\nSYNTHETIC_KEY_DATA\n-----END " + "PRIVATE KEY-----"
        fake_gkey = "AIza" + "Sy" + "0123456789abcdef0123456789abcde"
        fake_sk = "sk-" + "synthetic0123456789abcdef"
        fake_wh = "https://discord" + ".com/api/" + "webhooks/1234567890/SyntheticTokenValueXYZ"
        cases = [
            ("DISCORD_BOT_TOKEN=SYNTHETIC_BOT_VALUE_987654", "SYNTHETIC_BOT_VALUE_987654"),
            (f"GEMINI_API_KEY={fake_gkey}", fake_gkey),
            ("DB_PASSWORD=SyntheticPassword999", "SyntheticPassword999"),
            ("AUTH_SECRET=SyntheticSecret999", "SyntheticSecret999"),
            (f"webhook={fake_wh}", "SyntheticTokenValueXYZ"),
            ("Authorization: Bot " + "A" * 28, "A" * 28),
            (f"token: {fake_sk}", fake_sk),
            (pem, "SYNTHETIC_KEY_DATA"),
            ("https://example.test/api?key=SyntheticQuerySecret123&x=1", "SyntheticQuerySecret123"),
        ]
        for raw, secret in cases:
            red = redact(raw)
            assert secret not in red, f"secret leaked: {raw!r} -> {red!r}"
        assert "[REDACTED:API_KEY]" in redact(f"token: {fake_sk}")
        assert "[REDACTED:PRIVATE_KEY]" in redact(pem)

        # 4. run_cmd kills entire process group (grandchild does not survive timeout)
        pid_file = root / "grandchild.pid"
        try:
            run_cmd(
                f"sleep 30 & echo $! > {shlex.quote(str(pid_file))}; wait",
                timeout_s=0.4,
                shell=True,
            )
            raise AssertionError("expected TimeoutExpired")
        except subprocess.TimeoutExpired:
            pass
        time.sleep(0.1)
        if pid_file.is_file():
            gpid = int(pid_file.read_text(encoding="utf-8").strip())
            try:
                os.kill(gpid, 0)
                raise AssertionError(f"grandchild pid {gpid} survived killpg")
            except ProcessLookupError:
                pass

        # 5. rotate_jsonl trims oversized log and preserves newest lines
        ev_file = root / "events.jsonl"
        ev_file.write_text("\n".join(f'{{"i":{i}}}' for i in range(50)) + "\n", encoding="utf-8")
        assert rotate_jsonl(ev_file, keep_lines=10, max_bytes=100) is True
        kept = ev_file.read_text(encoding="utf-8").splitlines()
        assert len(kept) == 10 and kept[-1] == '{"i":49}' and kept[0] == '{"i":40}'
        assert stat.S_IMODE(ev_file.stat().st_mode) == 0o600

    print("PURE_LIB_SELFTEST_OK: 5/5 checks passed")
    return 0


if __name__ == "__main__":
    if "--selftest" in sys.argv[1:]:
        raise SystemExit(_run_selftest())
    print("Usage: python3 pure_lib.py --selftest", file=sys.stderr)
    raise SystemExit(2)
