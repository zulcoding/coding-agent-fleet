import sys
import threading
import unittest

from lazy_mcp import LazyMcpError, LazyMcpManager


class FakeProc:
    _next_pid = 1000

    def __init__(self):
        FakeProc._next_pid += 1
        self.pid = FakeProc._next_pid
        self._rc = None
        self.terminated = False

    def poll(self):
        return self._rc

    def terminate(self):
        self.terminated = True
        self._rc = -15

    def kill(self):
        self._rc = -9

    def wait(self, timeout=None):
        return self._rc


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def manager(clock=None, popen=None, **kw):
    calls = []

    def default_popen(argv, **kwargs):
        calls.append(argv)
        return FakeProc()

    kw.setdefault("killpg", lambda pid, sig: (_ for _ in ()).throw(
        ProcessLookupError()) if sig == 0 else None)
    # Fake terminate path: group probe says gone after leader wait.
    m = LazyMcpManager(clock=clock or Clock(),
                       popen=popen or default_popen, **kw)
    return m, calls


class LazyMcpTests(unittest.TestCase):
    def test_register_spawns_nothing(self):
        m, calls = manager()
        m.register("a", ["srv-a"])
        self.assertEqual(calls, [])
        st = m.status()
        self.assertEqual(st["running"], 0)
        self.assertEqual(st["servers"][0]["state"], "stopped")
        self.assertEqual(st["servers"][0]["spawn_count"], 0)
        self.assertNotIn("argv", st["servers"][0])

    def test_first_use_spawns_once_and_reuses(self):
        m, calls = manager()
        m.register("a", ["srv-a"])
        p1 = m.ensure_started("a")
        p2 = m.ensure_started("a")
        self.assertIs(p1, p2)
        self.assertEqual(len(calls), 1)
        self.assertEqual(m.status()["servers"][0]["spawn_count"], 1)

    def test_concurrent_first_use_single_flight(self):
        gate = threading.Event()
        calls = []

        def slow_popen(argv, **kwargs):
            calls.append(argv)
            gate.wait(5)
            return FakeProc()

        m, _ = manager(popen=slow_popen)
        m.register("a", ["srv-a"])
        results = []
        threads = [threading.Thread(
            target=lambda: results.append(m.ensure_started("a")))
            for _ in range(8)]
        for t in threads:
            t.start()
        gate.set()
        for t in threads:
            t.join(5)
        self.assertEqual(len(calls), 1)
        self.assertEqual(len({id(p) for p in results}), 1)

    def test_idle_reap_and_restart_after_reap(self):
        clock = Clock()
        m, calls = manager(clock=clock)
        m.register("a", ["srv-a"], idle_timeout=60)
        m.ensure_started("a")
        clock.now += 59
        self.assertEqual(m.reap_idle(), [])
        clock.now += 1
        self.assertEqual(m.reap_idle(), ["a"])
        self.assertEqual(m.status()["running"], 0)
        m.ensure_started("a")  # restart after reap
        self.assertEqual(len(calls), 2)
        self.assertEqual(m.status()["servers"][0]["spawn_count"], 2)

    def test_touch_defers_reap(self):
        clock = Clock()
        m, _ = manager(clock=clock)
        m.register("a", ["srv-a"], idle_timeout=60)
        m.ensure_started("a")
        clock.now += 50
        m.touch("a")
        clock.now += 50
        self.assertEqual(m.reap_idle(), [])

    def test_spawn_failure_backoff_then_recovery(self):
        clock = Clock()
        attempts = []

        def flaky(argv, **kwargs):
            attempts.append(argv)
            if len(attempts) < 3:
                raise FileNotFoundError("nope")
            return FakeProc()

        m, _ = manager(clock=clock, popen=flaky, backoff_base=2.0)
        m.register("a", ["srv-a"])
        with self.assertRaises(LazyMcpError) as ctx:
            m.ensure_started("a")
        self.assertEqual(ctx.exception.retry_after, 2.0)
        self.assertEqual(m.status()["servers"][0]["state"], "failed")
        with self.assertRaises(LazyMcpError):  # still in backoff, no spawn
            m.ensure_started("a")
        self.assertEqual(len(attempts), 1)
        clock.now += 2.0
        with self.assertRaises(LazyMcpError) as ctx:
            m.ensure_started("a")
        self.assertEqual(ctx.exception.retry_after, 4.0)  # exponential
        clock.now += 4.0
        m.ensure_started("a")
        st = m.status()["servers"][0]
        self.assertEqual(st["state"], "running")
        self.assertEqual(st["failures"], 0)

    def test_dead_process_restarts_on_next_use(self):
        m, calls = manager()
        m.register("a", ["srv-a"])
        proc = m.ensure_started("a")
        proc._rc = 1  # exited on its own
        self.assertEqual(m.status()["servers"][0]["state"], "stopped")
        m.ensure_started("a")
        self.assertEqual(len(calls), 2)

    def test_stop_all_cleanup(self):
        m, _ = manager()
        m.register("a", ["srv-a"])
        m.register("b", ["srv-b"])
        pa = m.ensure_started("a")
        m.stop_all()
        self.assertEqual(m.status()["servers"][0]["state"], "stopped")
        self.assertEqual(m.status()["running"], 0)

    def test_validation_and_unknown(self):
        m, _ = manager()
        with self.assertRaises(ValueError):
            m.register("x", [])
        with self.assertRaises(ValueError):
            m.register("x", "srv-x")  # shell string rejected
        with self.assertRaises(ValueError):
            m.register("", ["srv"])
        m.register("a", ["srv-a"])
        with self.assertRaises(ValueError):
            m.register("a", ["srv-a"])
        with self.assertRaises(LazyMcpError):
            m.ensure_started("ghost")

    def test_active_lease_blocks_reap_until_release(self):
        clock = Clock()
        m, _ = manager(clock=clock)
        m.register("a", ["srv-a"], idle_timeout=60)
        with m.acquire("a"):
            clock.now += 3600  # operation far longer than idle timeout
            self.assertEqual(m.tick(), [])
            self.assertEqual(m.status()["running"], 1)
            self.assertEqual(m.status()["servers"][0]["active"], 1)
        clock.now += 61
        self.assertEqual(m.tick(), ["a"])

    def test_lease_reservation_atomic_vs_tick(self):
        # Tick racing lease entry can never reap the leased generation:
        # reservation+spawn are one lock transaction.
        import time as _t
        clock = Clock()
        m, _ = manager(clock=clock)
        m.register("a", ["srv-a"], idle_timeout=0.05)
        for _ in range(50):
            clock.now += 100  # far past idle timeout before each lease
            stop = threading.Event()
            def ticker():
                while not stop.is_set():
                    m.tick()
            t = threading.Thread(target=ticker); t.start()
            try:
                with m.acquire("a") as proc:
                    self.assertIsNone(proc.poll())
                    self.assertEqual(
                        m.status()["servers"][0]["active"], 1)
            finally:
                stop.set(); t.join(5)
            clock.now += 100
            self.assertEqual(m.tick(), ["a"])  # reap only after release

    def test_lease_rollback_on_spawn_failure(self):
        def boom(argv, **kw):
            raise FileNotFoundError("nope")
        m, _ = manager(popen=boom)
        m.register("a", ["srv-a"])
        with self.assertRaises(LazyMcpError):
            with m.acquire("a"):
                pass
        self.assertEqual(m.status()["servers"][0]["active"], 0)

    def test_parent_exits_child_group_cleaned(self):
        # Real fixture: leader spawns same-group child then exits.
        import os, time
        m = LazyMcpManager(term_grace=2.0)
        code = ("import subprocess,sys;"
                "subprocess.Popen([sys.executable,'-c',"
                "'import time;time.sleep(30)'])")
        m.register("fam", [sys.executable, "-c", code], idle_timeout=0.05)
        proc = m.ensure_started("fam")
        proc.wait(timeout=5)  # leader exits, child remains in group
        time.sleep(0.3)
        self.assertEqual(m.status()["servers"][0]["state"], "stopping")
        m.stop("fam")
        st = m.status()["servers"][0]
        self.assertEqual(st["state"], "stopped")
        with self.assertRaises(ProcessLookupError):
            os.killpg(proc.pid, 0)

    def test_real_process_lifecycle(self):
        m = LazyMcpManager()
        m.register("sleeper",
                   [sys.executable, "-c", "import time; time.sleep(30)"],
                   idle_timeout=0.05)
        self.assertEqual(m.status()["running"], 0)
        proc = m.ensure_started("sleeper")
        self.assertIsNone(proc.poll())
        st = m.status()["servers"][0]
        self.assertEqual(st["state"], "running")
        if sys.platform.startswith("linux"):
            self.assertGreater(st["rss_bytes"], 0)
        import time
        time.sleep(0.1)
        self.assertEqual(m.reap_idle(), ["sleeper"])
        self.assertIsNotNone(proc.poll())


if __name__ == "__main__":
    unittest.main()
