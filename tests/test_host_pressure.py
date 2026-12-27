"""A heavy room is not started on a host that is overloaded or short of disk; the ticket waits instead."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from autopilot.gate.flow import Step
from autopilot.gate.pressure import DRAIN_FILE, DRAIN_SECONDS, HostPressure, PressureLimits
from autopilot.kernel.config import ConfigError, Layer, LayerInput
from autopilot.kernel.interfaces import CheckState
from autopilot.kernel.options import BUILTIN
from autopilot.kernel.states import State
from tests.test_flow import FIX
from tests.test_owner_comments import REPO, TICKET, FlowFixture


class Host:
    """Files standing in for /proc, and a clock that moves when the sampler sleeps."""

    def __init__(self, root: Path) -> None:
        self.stat, self.load = root / "stat", root / "loadavg"
        self.now = 0.0
        self.set(total=1000, steal=0, load=0.2)
        self.sleeps: list[float] = []

    def set(self, *, total: int, steal: int, load: float) -> None:
        # user nice system idle iowait irq softirq steal: the steal column is the 8th number
        self.stat.write_text(f"cpu  {total - steal} 0 0 0 0 0 0 {steal} 0 0\ncpu0 1 2 3\n", encoding="ascii")
        self.load.write_text(f"{load} 0.5 0.5 1/100 4242\n", encoding="ascii")

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds
        self.set(total=2000, steal=self.steal_after, load=0.2)

    steal_after = 0


class PressureTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.host = Host(self.root)

    def pressure(
        self, cpus: int | None = 2, disks: tuple[Path, ...] = (), cache: float = 20.0, **limits: float
    ) -> HostPressure:
        return HostPressure(
            PressureLimits(**limits), disk_paths=disks, stat_path=self.host.stat, loadavg_path=self.host.load,
            cpus=lambda: cpus, clock=lambda: self.host.now, sleep=self.host.sleep, cache_seconds=cache,
        )  # fmt: skip

    def test_a_quiet_host_may_start_a_room(self) -> None:
        self.assertEqual(self.pressure(disks=(self.root,), min_free_gb=0.0).busy(), "")

    def test_load_per_cpu_over_the_limit_waits(self) -> None:
        self.host.set(total=1000, steal=0, load=3.5)
        why = self.pressure(cpus=2).busy()  # 1.75 per CPU
        self.assertIn("load 3.5 on 2 CPUs", why)
        self.assertEqual(self.pressure(cpus=4).busy(), "")  # 0.875 per CPU

    def test_cpu_stolen_by_neighbours_over_the_limit_waits(self) -> None:
        self.host.steal_after = 600  # 600 of the 1000 ticks between the two reads
        self.assertIn("60% of CPU time stolen", self.pressure().busy())
        self.assertEqual(self.host.sleeps, [1.0])  # two reads, one second apart

    def test_the_second_look_compares_with_the_first_instead_of_sleeping(self) -> None:
        pressure = self.pressure(cache=0.0)
        pressure.busy()
        self.host.now += 5
        self.host.set(total=3000, steal=100, load=0.2)  # 100 stolen of 1000 more ticks: 10%
        self.assertEqual(pressure.busy(), "")
        self.assertEqual(self.host.sleeps, [1.0])
        self.host.now += 5
        self.host.set(total=4000, steal=900, load=0.2)  # 800 of 1000: 80%
        self.assertIn("80%", pressure.busy())

    def test_an_answer_is_shared_for_a_while(self) -> None:
        pressure = self.pressure()
        pressure.busy()
        self.host.set(total=1000, steal=0, load=50.0)
        self.assertEqual(pressure.busy(), "")  # not looked at again yet
        self.host.now += 60
        self.assertIn("load 50.0", pressure.busy())

    def test_too_little_free_disk_waits(self) -> None:
        why = self.pressure(disks=(self.root,), min_free_gb=10_000_000.0).busy()
        self.assertIn("short of disk", why)
        self.assertIn(str(self.root), why)

    def test_a_host_that_cannot_be_read_is_not_busy(self) -> None:
        self.host.stat.unlink()
        self.host.load.write_text("garbage")
        self.assertEqual(self.pressure(cpus=None, disks=(self.root / "nowhere",)).busy(), "")


class OptionsTest(unittest.TestCase):
    def resolve(self, **values: object) -> dict[str, object]:
        return dict(BUILTIN.resolve([LayerInput(Layer.HOST, "t", values)]).values)

    def test_defaults_are_conservative(self) -> None:
        got = self.resolve()
        self.assertEqual(
            (got["host.max_load_per_cpu"], got["host.max_cpu_steal_percent"], got["host.min_free_disk_gb"]),
            (1.5, 30.0, 5.0),
        )
        self.assertIs(got["notify.issue_comments"], True)

    def test_values_are_checked(self) -> None:
        self.assertEqual(self.resolve(**{"host.max_load_per_cpu": 3})["host.max_load_per_cpu"], 3.0)
        for key, bad in (("host.max_load_per_cpu", 0), ("host.max_load_per_cpu", "high"),
                         ("host.max_cpu_steal_percent", 101), ("host.min_free_disk_gb", -1),
                         ("host.wait_seconds", 5), ("notify.issue_comments", "yes")):  # fmt: skip
            with self.assertRaises(ConfigError, msg=f"{key}={bad}"):
                self.resolve(**{key: bad})

    def test_a_repository_policy_cannot_set_host_limits(self) -> None:
        with self.assertRaises(ConfigError):
            BUILTIN.resolve([LayerInput(Layer.REPO, "policy", {"host.max_load_per_cpu": 99.0})])
        with self.assertRaises(ConfigError):
            BUILTIN.resolve([LayerInput(Layer.REPO, "policy", {"notify.issue_comments": False})])


class FlowWaitsTest(FlowFixture):
    """The ticket waits (an ordinary wait of minutes) before any room starts, and goes on when the host calms."""

    def test_a_busy_host_keeps_the_writer_from_starting(self) -> None:
        busy = ["the host is busy: load 9.0 on 2 CPUs"]
        flow = self.flow()
        flow.pressure = lambda: busy[0]
        flow.pressure_wait_seconds = 300
        self.assertEqual([step.value for _, step in flow.run_once()], ["waiting"])
        self.assertEqual(len(self.writer.started), 0)
        current = self.ledger.ticket(TICKET)
        self.assertIs(current.state, State.WAITING_RESOURCE)
        self.assertEqual(current.wake, f"at:{self.now[0] + 300:.0f}")
        self.assertEqual(self.notifier.sent, [])  # an ordinary wait: nobody is told
        busy[0] = ""
        self.now[0] += 301
        flow.run_once()
        self.assertGreaterEqual(len(self.writer.started), 1)
        self.assertIsNot(self.ledger.ticket(TICKET).state, State.WAITING_RESOURCE)

    def test_a_measure_that_blows_up_does_not_stop_the_work(self) -> None:
        def broken() -> str:
            raise OSError("no /proc")

        flow = self.flow()
        flow.pressure = broken
        flow.run_once()
        self.assertGreaterEqual(len(self.writer.started), 1)

    def test_a_published_ticket_waits_only_for_disk_or_an_install_before_its_test_room_and_merge(self) -> None:
        self.writer.script = FIX
        flow = self.flow()
        self.assertEqual([step for _, step in flow.run_once()], [Step.PUBLISHED])
        head = str(self.ledger.facts(TICKET)["head"])
        self.forge.checks[(REPO, head)] = CheckState.PASSED
        flow.light_pressure = lambda: "a new version of the gate is being installed"
        self.assertEqual(flow.settle(TICKET), Step.PENDING)
        self.assertIs(self.ledger.ticket(TICKET).state, State.PUBLISHED)  # stays where it is, nothing merged
        flow.light_pressure = lambda: ""
        flow.pressure = lambda: "the host is busy: load 9.0 on 2 CPUs"  # load alone does not hold judging back
        self.assertNotEqual(flow.settle(TICKET), Step.PENDING)  # the room ran: merged or sent back


class LightAndDrainTest(PressureTest):
    def test_a_light_room_ignores_the_load_but_not_the_disk(self) -> None:
        self.host.set(total=1000, steal=0, load=9.0)
        pressure = self.pressure(cpus=2, disks=(self.root,), min_free_gb=0.0)
        self.assertIn("the host is busy", pressure.busy())
        self.assertEqual(pressure.light(), "")
        self.assertIn("short of disk", self.pressure(cpus=2, disks=(self.root,), min_free_gb=10**9).light())

    def test_a_fresh_install_mark_stops_every_room_and_an_old_one_is_ignored(self) -> None:
        import os

        mark = self.root / DRAIN_FILE
        mark.touch()
        pressure = self.pressure(disks=(self.root,), min_free_gb=0.0)
        pressure.drain = mark
        self.assertIn("being installed", pressure.light())
        self.assertIn("being installed", pressure.busy())
        old = mark.stat().st_mtime - DRAIN_SECONDS - 60
        os.utime(mark, (old, old))
        self.assertEqual(pressure.light(), "")
        mark.unlink()
        self.assertEqual(pressure.light(), "")


if __name__ == "__main__":
    unittest.main()
