"""Host-wide concurrency limit for unattended controllers.

N slot files in [host].slots_dir; a controller holds an exclusive flock on one
of them for as long as it drives a run. The kernel releases the lock when the
process exits or crashes, so a dead controller never keeps a slot. No queue,
no database: a controller that finds every slot taken waits and retries.

slots_dir defaults to the developer's own runs/.slots (a per-developer limit).
On a shared host it points at a directory all factory developers can open,
e.g. /Users/Shared/ai-factory/slots (group-writable, set up by an admin).
Slot files carry no run data; who holds a slot is visible only to its owner.
"""
from __future__ import annotations

import contextlib
import fcntl
import os
import time

from .common import Factory, FactoryError

POLL_S = 5.0


def _open(path) -> int:
    try:
        return os.open(path, os.O_RDWR | os.O_CREAT, 0o666)
    except PermissionError:
        return os.open(path, os.O_RDONLY)   # a slot file another developer created


def try_acquire(factory: Factory):
    """Return (index, fd) of a free slot, or None."""
    factory.slots_dir.mkdir(parents=True, exist_ok=True)
    for i in range(factory.max_concurrent_runs):
        try:
            fd = _open(factory.slots_dir / f"slot-{i}.lock")
        except OSError as exc:
            raise FactoryError(f"cannot open concurrency slot in {factory.slots_dir}: {exc.strerror}")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return i, fd
        except BlockingIOError:
            os.close(fd)
    return None


@contextlib.contextmanager
def hold(factory: Factory, on_wait=None, poll_s: float = POLL_S, timeout_s: float | None = None):
    """Wait for a slot and hold it for the block. `on_wait()` is called once
    if the controller has to wait."""
    got = try_acquire(factory)
    waited, t0 = False, time.monotonic()
    while got is None:
        if not waited and on_wait:
            on_wait()
        waited = True
        if timeout_s is not None and time.monotonic() - t0 > timeout_s:
            raise FactoryError("no concurrency slot became free")
        time.sleep(poll_s)
        got = try_acquire(factory)
    index, fd = got
    try:
        yield {"slot": index, "waited": waited, "waited_s": round(time.monotonic() - t0, 1)}
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def usage(factory: Factory) -> dict:
    """How many slots are taken right now (by anyone on the host)."""
    busy = 0
    if factory.slots_dir.is_dir():
        for i in range(factory.max_concurrent_runs):
            path = factory.slots_dir / f"slot-{i}.lock"
            if not path.exists():
                continue
            fd = _open(path)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fd, fcntl.LOCK_UN)
            except BlockingIOError:
                busy += 1
            finally:
                os.close(fd)
    return {"slots": factory.max_concurrent_runs, "busy": busy, "dir": str(factory.slots_dir)}
