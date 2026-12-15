import json
import subprocess as sp
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import watch

CID = "a" * 64
IMAGE = "sha256:" + CID


class Evidence(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for obj in [patch.object(watch, "RESULTS", self.root),
                    patch.object(watch, "check_host")]:
            obj.start()
            self.addCleanup(obj.stop)

    def test_interrupted_create(self):
        with patch.object(watch, "create", side_effect=KeyboardInterrupt()):
            with self.assertRaises(KeyboardInterrupt):
                watch.trial(IMAGE, {"profile": "preflight"})
        file, = self.root.glob("*.json")
        data = json.loads(file.read_text())
        self.assertEqual(data["stop"], "KeyboardInterrupt")
        info = {"Id": CID, "Config": {"Labels": {watch.LABEL: data["run"]}},
                "State": {"Running": False, "ExitCode": 70, "OOMKilled": False, "Error": ""}}

        def docker(*args, **kwargs):
            if args[0] == "ps":
                return CID
            if args[0] == "rm":
                evidence = json.loads(file.read_text())
                self.assertEqual(evidence["docker"]["ExitCode"], 70)
                self.assertEqual(evidence["stop"], "KeyboardInterrupt")
                return CID
            return json.dumps([info])

        with patch.object(watch, "docker", docker):
            watch.recover(file)
        self.assertEqual(json.loads(file.read_text())["cid"], CID)

    def test_deadline(self):
        times = []

        def stall(*args, **kwargs):
            times.append(kwargs["timeout"])
            raise sp.TimeoutExpired("docker", 5)

        with patch.object(watch.sp, "check_output", stall):
            with self.assertRaises(sp.TimeoutExpired):
                watch.remove(CID, "id", deadline=watch.clock() + 0.1)
        self.assertLessEqual(times[0], 0.1)

    def test_identity(self):
        info = {"Image": IMAGE, "Config": {"Labels": {"sipper.bench.revision": "development"}}}
        with self.assertRaises(ValueError):
            watch.provenance(info, IMAGE, "smoke")

    def test_pack_lock(self):
        with watch.exclusive():
            result = sp.run(["bench/pack"], cwd=watch.ROOT, env={"PATH":"/bin:/usr/bin", "DOCKER_HOST":"unix:///nonexistent"},
                            capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"docker daemon", result.stderr.lower())

    def test_host_gate_reads_cgroup(self):
        for name, value in [("memory.max", 1073741824), ("memory.swap.max", 0),
                            ("cpu.max", "100000 100000"), ("pids.max", 256)]:
            (self.root / name).write_text(str(value))
        watch.host_limits(self.root)
        (self.root / "pids.max").write_text("max")
        with self.assertRaises(ValueError):
            watch.host_limits(self.root)

    def test_output_is_not_control(self):
        import gate
        with patch.object(gate, "report") as send:
            gate.forward(b'{"done":0,"pulse":true}')
            send.assert_called_once_with(result={"done": 0, "pulse": True})
