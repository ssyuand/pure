import errno
import importlib.util
import os
import pathlib
import tempfile
import threading
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
DISPATCHER_PATH = SCRIPTS_DIR / "pure-task-dispatcher.py"


def _load_dispatcher():
    spec = importlib.util.spec_from_file_location("pure_task_dispatcher_w4", DISPATCHER_PATH)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def _run_with_timeout(fn, timeout: float = 1.5):
    box: dict[str, object] = {}

    def target() -> None:
        try:
            box["result"] = fn()
        except BaseException as exc:
            box["exc"] = exc

    t = threading.Thread(target=target, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        raise TimeoutError(f"call blocked for >{timeout}s (likely missing O_NONBLOCK on FIFO)")
    if "exc" in box:
        raise box["exc"]  # type: ignore[misc]
    return box.get("result")


class TestDispatcherFifoHardening(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="w4-disp-fifo-")
        self.root = pathlib.Path(self._td.name)
        self.mod = _load_dispatcher()

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_open_nofollow_refuses_fifo_without_blocking(self) -> None:
        fifo = self.root / "pipe"
        os.mkfifo(fifo)
        for flags in (
            os.O_RDONLY,
            os.O_RDWR,
            os.O_CREAT | os.O_RDWR,
            os.O_CREAT | os.O_APPEND | os.O_WRONLY,
        ):
            with self.subTest(flags=flags):
                with self.assertRaises(OSError) as ctx:
                    _run_with_timeout(
                        lambda f=flags: self.mod._open_nofollow(fifo, f, 0o600, "test-fifo")
                    )
                self.assertIn(ctx.exception.errno, (errno.EINVAL, errno.ENXIO))

    def test_state_and_events_paths_refuse_fifo(self) -> None:
        state_fifo = self.root / "state.json"
        events_fifo = self.root / "events.jsonl"
        os.mkfifo(state_fifo)
        os.mkfifo(events_fifo)
        with self.assertRaises(OSError) as ctx_s:
            _run_with_timeout(lambda: self.mod._read_state(state_fifo))
        self.assertIn(ctx_s.exception.errno, (errno.EINVAL, errno.ENXIO))
        with self.assertRaises(OSError) as ctx_e:
            _run_with_timeout(lambda: self.mod._append_events(events_fifo, [{"event": "TASK_READY"}]))
        self.assertIn(ctx_e.exception.errno, (errno.EINVAL, errno.ENXIO))


if __name__ == "__main__":
    unittest.main()
