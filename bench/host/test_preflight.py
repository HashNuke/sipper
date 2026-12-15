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

    def test_idle(self):
        log = watch.trial(IMAGE, {"profile": "preflight"}, 30)
        self.assertEqual(log["docker"]["ExitCode"], 0)
        self.assertEqual(log["output"][-1]["schedulers"], 1)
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
        time.sleep(3)
        self.assertFalse(watch.inspect(cid)["State"]["Running"])
        try:
            watch.recover(file)
            self.assertNotEqual(json.loads(file.read_text())["docker"]["ExitCode"], 0)
        finally:
            if watch.docker("ps", "-aq", "--filter=id=" + cid):
                watch.remove(cid, json.loads(file.read_text())["run"])
