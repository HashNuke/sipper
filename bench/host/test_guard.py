import unittest
from guard import limits, stop, binary_point, exclusive, verify_identity
import tempfile
from pathlib import Path


class GuardTest(unittest.TestCase):
    def test_isolation(self):
        values = dict(memory_max="1610612736", memory_swap_max="0",
                      cpu_max="200000 100000", pids_max="256", interfaces=["lo"])
        limits(**values)
        for key in values:
            with self.subTest(key=key), self.assertRaises(ValueError):
                limits(**{**values, key: "max"})

    def test_abort(self):
        self.assertIsNone(stop(4 << 30, 0, 0, 0, {}, 0))
        for key, value in enumerate([1024, 2, 1536 << 20, 231, {"max": 1}, 2]):
            args = [4 << 30, 0, 0, 0, {}, 0]
            args[key] = value
            self.assertTrue(stop(*args))
        for event in ("oom", "oom_kill"):
            self.assertTrue(stop(4 << 30, 0, 0, 0, {event: 1}, 0))

    def test_lock(self):
        with tempfile.TemporaryDirectory() as root:
            with exclusive(Path(root)):
                with self.assertRaises(BlockingIOError), exclusive(Path(root)):
                    self.fail("duplicate run")

    def test_cleanup_rejects_stale_identity(self):
        info = {"Id": "a" * 64, "Config": {"Labels": {"sipper.bench.run": "mine"}}}
        verify_identity(info, "a" * 64, "mine")
        for cid, label in [("a", "mine"), ("a" * 64, "other")]:
            with self.assertRaises(ValueError):
                verify_identity(info, cid, label)

    def test_binary_search(self):
        for ceiling in range(101):
            points = {}
            while (rate := binary_point(points)) is not None:
                self.assertNotIn(rate, points)
                points[rate] = "pass" if rate <= ceiling else "fail"
            self.assertEqual(max((r for r in points if points[r] == "pass"), default=0), ceiling)
            self.assertLessEqual(len(points), 8)
        for points in [{1: "abort"}, {1: "pass", 100: "inconclusive"}, {10: "fail", 20: "pass"}]:
            with self.assertRaises(ValueError):
                binary_point(points)

    def test_frozen_profile(self):
        for mem, quota in [(1 << 30, 200000), (1536 << 20, 100000), (1536 << 20,300000)]:
            with self.assertRaises(ValueError):
                limits(str(mem), "0", f"{quota} 100000", "256", ["lo"])
        cutoff = ((1536 << 20) * 9 + 9) // 10
        self.assertIsNone(stop(4 << 30,0,cutoff-1,0,{},0))
        self.assertEqual(stop(4 << 30,0,cutoff,0,{},0), "container memory")

    def test_parallel_execution_requires_two_allowed_cpus(self):
        from guard import parallelism
        with self.assertRaises(ValueError):
            parallelism({3})
        self.assertEqual(parallelism({1,3}),[1,3])
