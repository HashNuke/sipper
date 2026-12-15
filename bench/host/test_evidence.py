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
            result = sp.run(["bench/pack"], cwd=watch.ROOT, env={"PATH":"/bin:/usr/bin"},
                            capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"docker daemon", result.stderr.lower())

    def test_host_gate_reads_cgroup(self):
        for name, value in [("memory.max", 1610612736), ("memory.swap.max", 0),
                            ("cpu.max", "200000 100000"), ("pids.max", 256)]:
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

    def test_reverse_lock(self):
        with sp.Popen(["bash", "-ec", "source bench/host/local.sh; echo ready; read -r line"],
                      cwd=watch.ROOT, stdin=sp.PIPE, stdout=sp.PIPE) as proc:
            try:
                self.assertEqual(proc.stdout.readline(), b"ready\n")
                with self.assertRaises(BlockingIOError), watch.exclusive():
                    pass
            finally:
                proc.communicate(b"exit\n", timeout=5)

    def test_builder(self):
        def create(*args):
            file, = self.root.glob("*.json")
            self.assertIn(watch.LABEL + "=" + json.loads(file.read_text())["run"], args)
            return CID

        with patch.object(watch, "docker", create):
            watch.builder(IMAGE, "development")
        file, = self.root.glob("*.json")
        self.assertEqual(json.loads(file.read_text())["cid"], CID)

    def test_clean_measurement(self):
        sp.run(["git", "init", "-q", self.root], check=True)
        (self.root / "bench").mkdir()
        (self.root / "bench/.gitignore").write_bytes((watch.ROOT / "bench/.gitignore").read_bytes())
        def git(*args):
            return sp.check_output(["git", *args], cwd=self.root, text=True).strip()
        git("add", "bench")
        git("-c", "user.name=test", "-c", "user.email=test@example.org", "commit", "-qm", "test")
        for path in ["results/run.json", "host/__pycache__/guard.pyc"]:
            file = self.root / "bench" / path
            file.parent.mkdir(parents=True)
            file.touch()
        head = git("rev-parse", "HEAD")
        info = {"Image": IMAGE, "Config": {"Labels": {"sipper.bench.revision": head}}}
        with patch.object(watch, "ROOT", self.root):
            self.assertEqual(watch.provenance(info, IMAGE, "smoke"), head)

    def test_overflow(self):
        def overflow(proc, log, *_):
            log["errors"].append("x" * (1 << 20))
        with (patch.object(watch, "create", return_value=CID),
              patch.object(watch, "inspect", return_value={"Config":{"Labels":{"sipper.bench.base":IMAGE}}}),
              patch.object(watch, "isolation"), patch.object(watch, "provenance"),
              patch.object(watch.sp, "Popen"), patch.object(watch, "consume", overflow),
              patch.object(watch, "remove") as remove):
            watch.provenance.return_value = "development"
            with self.assertRaisesRegex(RuntimeError, "report overflow"):
                watch.trial(IMAGE, {"profile": "preflight"})
            remove.assert_called_once()
        file, = self.root.glob("*.json")
        self.assertLessEqual(file.stat().st_size, 1 << 20)

    def test_build_record(self):
        path = self.root / "builder-a.json"
        path.write_text(json.dumps(dict(cid=CID,run="builder-a",revision="rev",base=IMAGE)))
        info = {"Id": CID, "Config": {"Labels": {watch.LABEL:"builder-a"}}}
        with patch.object(watch, "inspect", return_value=info):
            watch.built(CID, IMAGE)
        self.assertEqual(json.loads(path.read_text())["image"], IMAGE)
        self.assertEqual(watch.build_record(IMAGE, "rev", IMAGE), "builder-a")
        with self.assertRaises(ValueError):
            watch.build_record(IMAGE, "other", IMAGE)

    def test_oversized_failure(self):
        file = self.root / "run.json"
        with self.assertRaises(RuntimeError):
            watch.save(file, dict(stop="z" * 1100000, docker={"Error":"z"*1100000}))
        self.assertLessEqual(file.stat().st_size, 1 << 20)

    def test_stream_bound(self):
        with self.assertRaisesRegex(RuntimeError, "report overflow"):
            watch.charge(999999, "😀" * 5000)
        self.assertEqual(watch.charge(42, "ok"), 47)

    def test_expired_cleanup(self):
        from unittest.mock import Mock
        proc = Mock()
        proc.poll.return_value = None
        proc.wait.side_effect = [sp.TimeoutExpired("docker",0),-9]
        watch.close_process(proc, watch.clock())
        proc.kill.assert_called_once()

    def test_tmpfs(self):
        config = dict(Memory=1610612736, MemorySwap=1610612736, NanoCpus=2*10**9, PidsLimit=256,
                      NetworkMode="none", ReadonlyRootfs=True, Privileged=False, CapDrop=["ALL"],
                      LogConfig={"Type":"none"}, Tmpfs={}, SecurityOpt=["no-new-privileges"], Init=True)
        info = {"Id": CID, "Config":{"User":"10001:10001","Labels":{watch.LABEL:"run"}},
                "Mounts":[], "HostConfig":config}
        with self.assertRaises(ValueError):
            watch.isolation(info,CID,"run")

    def test_long_trial_preserves_baseline_and_tail(self):
        ring = watch.SampleRing()
        log = {"samples":[]}
        for tick in range(2100):
            ring.append(log, {"t":tick})
        ticks = [s["t"] for s in log["samples"]]
        self.assertEqual(ticks[:320],list(range(320)))
        self.assertEqual(ticks[320:],list(range(1680,2100)))
        self.assertEqual(ring.size,sum(watch.charge(0,s) for s in log["samples"]))

    def test_disconnect_exits_between_inspection_and_kill(self):
        running = {"Id": CID, "Config":{"Labels":{watch.LABEL:"run"}}, "State":{"Running":True}}
        exited = running | {"State":{"Running":False,"ExitCode":70,"OOMKilled":False,"Error":""}}
        error = sp.CalledProcessError(1, ["docker","kill"])
        with (patch.object(watch,"inspect",side_effect=[running,exited]),
              patch.object(watch,"docker",side_effect=[error,CID]) as command):
            self.assertEqual(watch.remove(CID,"run")["ExitCode"],70)
            self.assertEqual(command.call_args.args,("rm",CID))
        with (patch.object(watch,"inspect",return_value=running),
              patch.object(watch,"docker",side_effect=error) as command):
            with self.assertRaises(sp.CalledProcessError):
                watch.remove(CID,"run")
            command.assert_called_once()

    def test_long_trial_keeps_gap_statistics_for_discarded_samples(self):
        ring = watch.SampleRing()
        log = {"samples":[]}
        for tick in range(1800):
            if tick != 501:
                ring.append(log, {"t":tick})
        self.assertEqual(log["sampling"],{"count":1799,"max_gap":2,"min_gap":1})


class Headroom(unittest.TestCase):
    def test_require_both_thresholds_over_actual_interval(self):
        minimum = 3 * watch.GIB
        for elapsed, idle, available, accepted in [
            (5, 10, minimum, True),
            (5, 10, minimum - 1, False),
            (6, 11, minimum, False),
            (6, 12, minimum, True),
        ]:
            log = {}
            with self.subTest(elapsed=elapsed, idle=idle, available=available), \
                    patch.object(watch, "available", return_value=available), \
                    patch.object(watch, "idle", return_value=100 + idle), \
                    patch.object(watch, "clock", return_value=20 + elapsed):
                if accepted:
                    self.assertEqual(watch.check_headroom(log, 20, 100), 20 + elapsed)
                else:
                    with self.assertRaisesRegex(RuntimeError, "insufficient idle headroom"):
                        watch.check_headroom(log, 20, 100)
                self.assertEqual(log["headroom"], dict(elapsed=elapsed, idle_seconds=idle, available=available))
