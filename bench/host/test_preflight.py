"""Opt-in real isolation checks, with no SIP traffic."""
import json
import os
import subprocess as sp
import sys
import time
import unittest
import uuid
from unittest.mock import patch

import watch

IMAGE = os.getenv("SIPPER_TEST_IMAGE")


@unittest.skipUnless(IMAGE, "requires a local test image")
class Preflight(unittest.TestCase):
    def tearDown(self):
        self.assertEqual(watch.docker("ps", "-aq", "--filter=label=" + watch.LABEL), "")

    def test_queue_stop(self):
        run = uuid.uuid4()
        with patch.object(watch.uuid,"uuid4",return_value=run), self.assertRaises(RuntimeError):
            watch.trial(IMAGE, {"profile":"queue_fault"}, 30)
        log = json.loads((watch.RESULTS / (run.hex + ".json")).read_text())
        self.assertNotEqual(log["docker"]["ExitCode"],0)
        self.assertFalse(log["docker"]["OOMKilled"])
        self.assertTrue(log["stop"])
        row = log["output"][-1]["queue_cap"]
        self.assertEqual(row["threshold"],4096)
        self.assertGreaterEqual(row["queued"],4096)

    def test_idle(self):
        log = watch.trial(IMAGE, {"profile": "preflight"}, 30)
        self.assertEqual(log["docker"]["ExitCode"], 0)
        self.assertEqual(log["output"][-1]["schedulers"], 2)
        self.assertGreaterEqual(len(log["gate"]["allowed_cpus"]), 2)
        self.assertGreaterEqual(len(log["samples"]), 5)

    def test_stop(self):
        for fault in [RuntimeError("pressure"), KeyboardInterrupt(), OSError("lost sampler")]:
            with patch.object(watch, "sample", side_effect=fault), self.assertRaises(type(fault)):
                watch.trial(IMAGE, {"profile": "preflight"}, 30)
        with self.assertRaises(TimeoutError):
            watch.trial(IMAGE, {"profile": "preflight"}, 11)

    def test_orphan(self):
        run = uuid.uuid4().hex
        child = sp.Popen([sys.executable, "-c",
                          "import watch, sys, uuid; watch.uuid.uuid4=lambda:uuid.UUID(sys.argv[2]); watch.trial(sys.argv[1], {'profile':'preflight'},30)",
                          IMAGE, run], cwd=watch.ROOT / "bench/host")
        try:
            for _ in range(40):
                cid = watch.docker("ps", "-q", "--no-trunc", "--filter=label=" + watch.LABEL + "=" + run)
                if cid:
                    break
                time.sleep(0.1)
            self.assertTrue(cid)
            file = watch.RESULTS / (watch.inspect(cid)["Config"]["Labels"][watch.LABEL] + ".json")
            time.sleep(0.6)
        finally:
            child.kill()
            child.wait()
        for _ in range(50):
            if not watch.inspect(cid)["State"]["Running"]:
                break
            time.sleep(0.1)
        self.assertFalse(watch.inspect(cid)["State"]["Running"])
        try:
            watch.recover(file)
            self.assertNotEqual(json.loads(file.read_text())["docker"]["ExitCode"], 0)
        finally:
            if watch.docker("ps", "-aq", "--filter=id=" + cid):
                watch.remove(cid, json.loads(file.read_text())["run"])

    def test_reject_wrong_container_limit(self):
        original = watch.docker

        def changed(*args, **kwargs):
            if args[0] == "create":
                args = ["--pids-limit=255" if a == "--pids-limit=256" else a for a in args]
            return original(*args, **kwargs)

        with patch.object(watch, "docker", changed), self.assertRaisesRegex(ValueError, "settings"):
            watch.trial(IMAGE, {"profile": "preflight"}, 30)

    def test_pressure_thresholds(self):
        original = watch.sample
        for changes, cause in [({"memory": 1536 << 20}, "container memory"),
                               ({"events": {"max": 1}}, "memory event")]:
            with patch.object(watch, "sample", lambda root: original(root) | changes):
                with self.assertRaisesRegex(RuntimeError, cause):
                    watch.trial(IMAGE, {"profile": "preflight"}, 30)

    def test_idle_limit(self):
        run = uuid.uuid4()
        with patch.object(watch.uuid, "uuid4", return_value=run), patch.object(watch, "idle", return_value=0):
            with self.assertRaisesRegex(RuntimeError, "idle headroom"):
                watch.trial(IMAGE, {"profile": "preflight"}, 30)
        log = json.loads((watch.RESULTS / (run.hex + ".json")).read_text())
        self.assertNotIn("release", log)
        self.assertEqual(log["headroom"]["idle_seconds"], 0)
        self.assertGreaterEqual(log["headroom"]["elapsed"], 5)
        self.assertGreater(log["headroom"]["available"], 0)
