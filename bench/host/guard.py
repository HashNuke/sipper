"""Policy shared by the external watchdog and the idle container gate."""
import fcntl
import os
import re
from contextlib import contextmanager
from pathlib import Path

LABEL = "sipper.bench.run"
GIB = 1 << 30
MEMORY = 1536 << 20
CPUS = 2
FLAGS = "+S 2:2 +SDcpu 1:1 +SDio 1 +sbwt none +sbwtdcpu none +sbwtdio none"


def parallelism(allowed):
    if len(allowed) < CPUS:
        raise ValueError("insufficient container CPU affinity")
    return sorted(allowed)


def limits(memory_max, memory_swap_max, cpu_max, pids_max, interfaces):
    quota, period = map(int, cpu_max.split())
    if (quota != CPUS * period or period <= 0 or int(memory_max) != MEMORY or
            memory_swap_max != "0" or pids_max != "256" or interfaces != ["lo"]):
        raise ValueError("unexpected isolation settings")


def stop(available, pressure, memory, tasks, events, silence):
    for hit, reason in [
        (available < GIB, "host memory"),
        (pressure > 1, "host pressure"),
        (memory * 10 >= MEMORY * 9, "container memory"),
        (tasks * 10 >= 256 * 9, "container tasks"),
        (any(events.get(k) for k in ("max", "oom", "oom_kill")), "memory event"),
        (silence >= 2, "heartbeat"),
    ]:
        if hit:
            return reason


@contextmanager
def exclusive(directory=Path("/run/lock")):
    fd = os.open(directory / "sipper-bench.lock",
                 os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def verify_identity(info, cid, run):
    if (not re.fullmatch("[0-9a-f]{64}", cid) or info["Id"] != cid or
            info["Config"]["Labels"].get(LABEL) != run):
        raise ValueError("container identity mismatch")


def binary_point(points):
    """Integer starts/s. A failed trial rejects a point, only three clean trials pass."""
    if set(points.values()) - {"pass", "fail"}:
        raise ValueError("inconclusive evidence")
    lo = max((r for r in points if points[r] == "pass"), default=0)
    hi = min((r for r in points if points[r] == "fail"), default=101)
    if lo >= hi:
        raise ValueError("non-monotone evidence")
    if hi - lo == 1:
        return None
    if not lo:
        return 1
    return (hi + lo) // 2
