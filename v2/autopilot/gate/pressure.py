"""Is the host too busy to start a heavy room? A zero-token look at the machine (SPEC §4.1).

A writer, a test run or a review each take a whole room's worth of CPU and disk. When the machine is already
loaded (load per CPU, CPU time stolen by neighbouring virtual machines) or nearly out of disk, starting
another one makes everything slower and can fill the disk; the ticket waits a few minutes instead, as for any
resource. Reading /proc that fails never blocks work: an unreadable measure counts as fine.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

GIB = 1024**3
SAMPLE_SECONDS = 1.0  # between the two reads of /proc/stat when there is no earlier read to compare with
FRESH_SECONDS = 600.0  # an earlier read older than this is not a sample of "now"
DRAIN_FILE = "installing"  # in the gate's state directory, next to the ledger; written by install/app.sh
DRAIN_SECONDS = 2 * 3600.0  # an install waits at most this long for the rooms (install/app.sh IDLE_WAIT)
DRAIN_REASON = "a new version of the gate is being installed"


@dataclass(frozen=True)
class PressureLimits:
    max_load_per_cpu: float = 1.5
    max_steal_percent: float = 30.0
    min_free_gb: float = 5.0


def _cpu_ticks(stat: Path) -> tuple[int, int] | None:
    """(all ticks, stolen ticks) from the first line of /proc/stat, or None when it cannot be read."""
    try:
        fields = stat.read_text(encoding="ascii").splitlines()[0].split()
        values = [int(v) for v in fields[1:]]
        return sum(values[:8]), values[7]  # user nice system idle iowait irq softirq steal (guest is inside user)
    except (OSError, ValueError, IndexError):
        return None


@dataclass
class HostPressure:
    """``busy()``: why a CPU-heavy room (a writer) should not start now, or ``""``. ``light()``: the same for a
    room that mostly waits on a remote model or is already limited by its own lane (analysis, review, test
    runs): only a short disk stops it. Samples are shared for ``cache_seconds`` (one process looks at the host
    once however many tickets ask). ``drain`` names a file whose presence (fresher than ``DRAIN_SECONDS``)
    means a new version is being installed: no room of either kind starts until it is gone."""

    limits: PressureLimits = field(default_factory=PressureLimits)
    disk_paths: Sequence[Path] = ()
    stat_path: Path = Path("/proc/stat")
    loadavg_path: Path = Path("/proc/loadavg")
    cpus: Callable[[], int | None] = os.cpu_count
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep
    cache_seconds: float = 20.0
    _last: tuple[float, tuple[int, int]] | None = field(default=None, repr=False)  # when, ticks at that time
    _cached: tuple[float, str] | None = field(default=None, repr=False)
    drain: Path | None = None
    wall: Callable[[], float] = time.time

    def draining(self) -> str:
        """A new version waits to be installed (install/app.sh): the rooms that run finish, no new one starts.
        A mark older than DRAIN_SECONDS is a leftover of an install that died, not a reason to stop."""
        if self.drain is None:
            return ""
        try:
            age = self.wall() - self.drain.stat().st_mtime
        except OSError:
            return ""
        return DRAIN_REASON if age < DRAIN_SECONDS else ""

    def light(self) -> str:
        return self.draining() or self._disk()

    def busy(self) -> str:
        drained = self.draining()
        if drained:
            return drained
        now = self.clock()
        if self._cached is not None and now - self._cached[0] < self.cache_seconds:
            return self._cached[1]
        fast = [r for r in (self._load(), self._disk()) if r]
        if fast:
            why = "; ".join(fast)
            self._cached = (self.clock(), why)
            return why
        why = self._steal()
        self._cached = (self.clock(), why)
        return why

    def _load(self) -> str:
        try:
            load = float(self.loadavg_path.read_text(encoding="ascii").split()[0])
        except (OSError, ValueError, IndexError):
            return ""
        cpus = self.cpus() or 1
        if load / cpus > self.limits.max_load_per_cpu:
            return f"the host is busy: load {load:.1f} on {cpus} CPUs (limit {self.limits.max_load_per_cpu:g} per CPU)"
        return ""

    def _shared_ticks_path(self) -> Path | None:
        if self.drain is None or not self.drain.parent.is_dir():
            return None
        return self.drain.with_name(".cpu-ticks")

    def _read_shared_ticks(self) -> tuple[float, tuple[int, int]] | None:
        path = self._shared_ticks_path()
        if path is None:
            return None
        try:
            parts = path.read_text(encoding="ascii").split()
            if len(parts) == 3:
                return float(parts[0]), (int(parts[1]), int(parts[2]))
        except (OSError, ValueError):
            return None
        return None

    def _write_shared_ticks(self, stamp: float, ticks: tuple[int, int]) -> None:
        path = self._shared_ticks_path()
        if path is None:
            return
        try:
            tmp = path.with_name(f".cpu-ticks.{os.getpid()}")
            tmp.write_text(f"{stamp:.3f} {ticks[0]} {ticks[1]}\n", encoding="ascii")
            tmp.replace(path)
        except OSError:
            return

    def _steal(self) -> str:
        """Share of CPU time taken by other virtual machines since the last read, or over ~1 s on the first."""
        now = self.clock()
        before = self._last
        if before is None or now - before[0] > FRESH_SECONDS:
            shared = self._read_shared_ticks()
            if shared is not None and 0.05 <= now - shared[0] <= FRESH_SECONDS:
                before = shared
            else:
                first = _cpu_ticks(self.stat_path)
                if first is None:
                    return ""
                before = (now, first)
                self.sleep(SAMPLE_SECONDS)
        after = _cpu_ticks(self.stat_path)
        if after is None:
            return ""
        done_at = self.clock()
        self._last = (done_at, after)
        self._write_shared_ticks(done_at, after)
        total = after[0] - before[1][0]
        if total <= 0:
            return ""
        percent = 100.0 * max(0, after[1] - before[1][1]) / total
        if percent > self.limits.max_steal_percent:
            return f"the host is busy: {percent:.0f}% of CPU time stolen (limit {self.limits.max_steal_percent:g}%)"
        return ""

    def _disk(self) -> str:
        for path in self.disk_paths:
            try:
                stats = os.statvfs(path)
            except OSError:
                continue
            free = stats.f_bavail * stats.f_frsize / GIB
            if free < self.limits.min_free_gb:
                return f"the host is short of disk: {free:.1f} GB free under {path} (need {self.limits.min_free_gb:g})"
        return ""
