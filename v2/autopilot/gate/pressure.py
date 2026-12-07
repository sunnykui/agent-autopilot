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
    """``busy()``: why a heavy room should not start now, or ``""``. Samples are shared for ``cache_seconds``
    (one process looks at the host once however many tickets ask)."""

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

    def busy(self) -> str:
        now = self.clock()
        if self._cached is not None and now - self._cached[0] < self.cache_seconds:
            return self._cached[1]
        why = "; ".join(r for r in (self._load(), self._steal(), self._disk()) if r)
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

    def _steal(self) -> str:
        """Share of CPU time taken by other virtual machines since the last read, or over ~1 s on the first."""
        before = self._last
        if before is None or self.clock() - before[0] > FRESH_SECONDS:
            first = _cpu_ticks(self.stat_path)
            if first is None:
                return ""
            before = (self.clock(), first)
            self.sleep(SAMPLE_SECONDS)
        after = _cpu_ticks(self.stat_path)
        if after is None:
            return ""
        self._last = (self.clock(), after)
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
