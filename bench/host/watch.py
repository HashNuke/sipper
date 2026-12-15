"""One trial. The local Docker CLI is the only bridge to the traffic namespace."""
import json
import os
import platform
import re
import select
import subprocess as sp
import time
import sys
import uuid
from pathlib import Path

from guard import limits, LABEL, FLAGS, GIB, CPUS, MEMORY, exclusive, stop, verify_identity

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "bench/results"
DOCKER = ["docker", "--host=unix:///var/run/docker.sock"]
clock = time.monotonic
SCRATCH = "rw,noexec,nosuid,size=32m,mode=1777"


def docker(*args, deadline=None):
    budget = 5 if deadline is None else min(5, deadline - clock())
    if budget <= 0:
        raise TimeoutError("cleanup deadline")
    return sp.check_output([*DOCKER, *args], text=True, timeout=budget).strip()


def inspect(cid, deadline=None):
    return json.loads(docker("inspect", "--type=container", cid, deadline=deadline))[0]


def check_host():
    if os.getenv("DOCKER_HOST") or os.getenv("DOCKER_CONTEXT"):
        raise ValueError("use the local default daemon")
    if len(os.sched_getaffinity(0)) < 4 or available() < 3 * GIB or pressure() > 1:
        raise ValueError("insufficient host headroom")
    if docker("info", "--format={{.CgroupVersion}}") != "2":
        raise ValueError("requires cgroups v2")
    if docker("ps", "-aq", "--filter=label=" + LABEL):
        raise ValueError("recover the previous run first")


def available():
    return int(re.search(r"MemAvailable:\s+(\d+)", Path("/proc/meminfo").read_text())[1]) * 1024


def pressure(path=Path("/proc/pressure/memory")):
    return float(re.search(r"full avg10=([0-9.]+)", path.read_text())[1])


def idle():
    return int(Path("/proc/stat").read_text().splitlines()[0].split()[4]) / os.sysconf("SC_CLK_TCK")


def check_headroom(log: dict, idle_start: float, idle_before: float) -> float:
    """Preserve the exact decision inputs even when the gate refuses traffic."""
    memory = available()
    spare = idle() - idle_before
    now = clock()
    elapsed = now - idle_start
    log["headroom"] = dict(elapsed=elapsed, idle_seconds=spare, available=memory)
    if spare < CPUS * elapsed or memory < 3 * GIB:
        raise RuntimeError("insufficient idle headroom")
    return now


def counters(path):
    return {k: int(v) for k, v in (line.split() for line in path.read_text().splitlines())}


def host_limits(root):
    limits(*( (root / field).read_text().strip() for field in
              ("memory.max", "memory.swap.max", "cpu.max", "pids.max")), ["lo"])


def sample(root):
    stat = counters(root / "memory.stat")
    return dict(memory=int((root / "memory.current").read_text()),
                peak=int((root / "memory.peak").read_text()),
                tasks=int((root / "pids.current").read_text()),
                events=counters(root / "memory.events"), cpu=counters(root / "cpu.stat"),
                mem={k: stat[k] for k in ("anon", "file", "shmem")},
                psi=pressure(root / "memory.pressure"), cpu_psi=pressure(root / "cpu.pressure"),
                available=available(), pressure=pressure())


def isolation(info, cid, run):
    verify_identity(info, cid, run)
    h = info["HostConfig"]
    required = dict(Memory=MEMORY, MemorySwap=MEMORY, NanoCpus=CPUS*10**9, PidsLimit=256,
                    NetworkMode="none", ReadonlyRootfs=True, Privileged=False,
                    Tmpfs={"/tmp": SCRATCH}, Init=True, SecurityOpt=["no-new-privileges"])
    if (any(h[k] != v for k, v in required.items()) or h.get("PortBindings") or
            h.get("Binds") or info["Mounts"] or h["LogConfig"]["Type"] != "none" or
            h["CapDrop"] != ["ALL"] or info["Config"]["User"] != "10001:10001"):
        raise ValueError("docker settings differ from manifest")


def create(image, run, params):
    return docker("create", "--pull=never", "--init", "-i", "--name=sipper-bench-" + run,
                  "--label", LABEL + "=" + run, "--memory=1536m", "--memory-swap=1536m",
                  "--cpus=2", "--pids-limit=256", "--network=none", "--read-only",
                  "--tmpfs=/tmp:" + SCRATCH, "--workdir=/tmp",
                  "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user=10001:10001",
                  "--log-driver=none", "-e", "ERL_CRASH_DUMP_BYTES=0", "-e", "ERL_FLAGS=" + FLAGS,
                  "-e", "BENCH_CONFIG=" + json.dumps(params), image,
                  "/usr/bin/python3", "-B", "/src/bench/host/gate.py")


def charge(size, message):
    size += len(json.dumps(message, separators=(",", ":"))) + 1
    if size > 1 << 20:
        raise RuntimeError("report overflow")
    return size


class SampleRing:
    """Reserve start-up and the first five minutes alongside a seven-minute tail."""
    def __init__(self):
        self.costs = []
        self.size = 0

    def append(self, log, snapshot):
        sampling = log.setdefault("sampling", {"count":0})
        if log["samples"]:
            gap = round(snapshot["t"] - log["samples"][-1]["t"], 3)
            sampling["max_gap"] = max(sampling.get("max_gap", gap), gap)
            sampling["min_gap"] = min(sampling.get("min_gap", gap), gap)
        sampling["count"] += 1
        if len(self.costs) == 740:
            log["samples"].pop(320)
            self.size -= self.costs.pop(320)
        cost = charge(0, snapshot)
        self.size += cost
        self.costs.append(cost)
        log["samples"].append(snapshot)


def consume(proc, log, start, deadline):
    idle_start = None
    last = clock()
    pulse = None
    event_file = None
    data = b""
    released = False
    finished = False
    next_sample = start
    size = 0
    retained = charge(0, log)
    ring = SampleRing()
    poll = select.poll()
    poll.register(proc.stdout, select.POLLIN)
    try:
        while clock() < deadline:
            for fd, _mask in poll.poll(100):
                if fd != proc.stdout.fileno():
                    event_file.seek(0)
                    event_file.read()
                    if stop(4 * GIB, 0, 0, 0, counters(root / "memory.events"), 0):
                        raise RuntimeError("memory event")
                    continue
                chunk = os.read(fd, 65536)
                if not chunk:
                    if data or proc.wait(timeout=2) or not finished:
                        raise RuntimeError("gate or workload exited abnormally")
                    return
                size += len(chunk)
                if size > 600000:
                    raise RuntimeError("output limit")
                data += chunk
                while b"\n" in data:
                    raw, data = data.split(b"\n", 1)
                    try:
                        msg = json.loads(raw)
                    except ValueError:
                        log["errors"].append(raw.decode(errors="replace")[:400])
                        raise RuntimeError("unexpected workload output")
                    if "pulse" in msg:
                        pulse = clock()
                    elif "ready" in msg and event_file is None:
                        if pulse is None:
                            raise RuntimeError("no initial pulse")
                        retained = charge(retained, msg)
                        log["gate"] = msg
                        pid = inspect(log["cid"])["State"]["Pid"]
                        root = Path("/sys/fs/cgroup") / Path(f"/proc/{pid}/cgroup").read_text().strip().split("::")[1].lstrip("/")
                        if log["cid"] not in str(root):
                            raise RuntimeError("non-local cgroup")
                        host_limits(root)
                        idle_start = clock()
                        idle_before = idle()
                        event_file = (root / "memory.events").open()
                        event_file.read()
                        poll.register(event_file, select.POLLPRI)
                    elif "done" in msg and released:
                        if msg["done"] != 0:
                            raise RuntimeError(f"workload exit {msg['done']}")
                        finished = True
                        next_sample = 0
                    elif "result" in msg:
                        log["output"].append(msg["result"])
                    elif "diagnostic" in msg:
                        log["errors"].append(msg["diagnostic"])
                    else:
                        raise ValueError("unrecognized gate event")
                    if "result" in msg or "diagnostic" in msg:
                        retained = charge(retained, msg.get("result", msg.get("diagnostic")))
                        if retained + ring.size > 1 << 20:
                            raise RuntimeError("report overflow")
            now = clock()
            if not event_file and not finished and now - start > 8:
                raise TimeoutError("startup")
            if pulse is not None and now - pulse >= 2:
                raise RuntimeError("heartbeat")
            if event_file and now >= next_sample:
                snapshot = sample(root)
                snapshot["t"] = round(now - start, 3)
                ring.append(log, snapshot)
                if retained + ring.size > 1 << 20:
                    raise RuntimeError("report overflow")
                log["peak"] = max(log["peak"], snapshot["peak"])
                reason = stop(*(snapshot[k] for k in ("available", "pressure", "memory", "tasks", "events")), now - pulse)
                if reason:
                    raise RuntimeError(reason)
                next_sample = now + 0.99
            if finished:
                if event_file:
                    poll.unregister(event_file)
                    event_file.close()
                    event_file = None
                    proc.stdin.write(b"X")
                    proc.stdin.flush()
                continue
            if now - last >= 0.35:
                command = b"."
                if event_file and not released and len(log["samples"]) >= 5 and now - idle_start >= 5:
                    now = check_headroom(log, idle_start, idle_before)
                    retained = charge(retained, log["headroom"])
                    if retained + ring.size > 1 << 20:
                        raise RuntimeError("report overflow")
                    if now - pulse >= 2:
                        raise RuntimeError("heartbeat")
                    if now >= deadline:
                        raise TimeoutError("trial deadline")
                    command = b"G"
                    log["release"] = round(now - start, 3)
                    released = True
                proc.stdin.write(command)
                proc.stdin.flush()
                last = now
        raise TimeoutError("trial deadline")
    finally:
        if event_file:
            event_file.close()


def save(file, log):
    encoded = json.dumps(log, separators=(",", ":"), ensure_ascii=True)
    overflow = len(encoded) > 1024 * 1024
    if overflow:
        log.update(stop=log["stop"] or "report overflow", samples=[], output=[], errors=[])
        for key in ("stop", "cleanup_error"):
            if key in log:
                log[key] = log[key][:400]
        if "docker" in log:
            log["docker"]["Error"] = log["docker"]["Error"][:400]
        if len(json.dumps(log)) > 1 << 20:
            for field in ("gate", "config"):
                log.pop(field, None)
        encoded = json.dumps(log)
    if len(encoded) > 1 << 20:
        raise RuntimeError("report overflow")
    tmp = file.with_suffix(".writing")
    with tmp.open("w") as stream:
        stream.write(encoded)
        stream.flush()
        os.fsync(stream.fileno())
    tmp.replace(file)
    if overflow:
        raise RuntimeError("report overflow")


def remove(cid, run, deadline=None, file=None, log=None):
    info = inspect(cid, deadline)
    verify_identity(info, cid, run)
    if info["State"]["Running"]:
        try:
            docker("kill", cid, deadline=deadline)
        except sp.CalledProcessError:
            # The gate can exit on stdin EOF after the first inspection.
            info = inspect(cid, deadline)
            verify_identity(info, cid, run)
            if info["State"]["Running"]:
                raise
        else:
            info = inspect(cid, deadline)
            verify_identity(info, cid, run)
    status = {k: info["State"][k] for k in ("ExitCode", "OOMKilled", "Error")}
    try:
        if file:
            log["docker"] = status
            save(file, log)
    finally:
        docker("rm", cid, deadline=deadline)
    return status


def provenance(info, image, profile):
    revision = info["Config"]["Labels"]["sipper.bench.revision"]
    if info["Image"] != image:
        raise ValueError("unexpected image")
    if profile != "preflight":
        head = sp.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        dirty = sp.check_output(["git", "status", "--porcelain"], cwd=ROOT)
        if revision != head or dirty:
            raise ValueError("measurement requires clean matching revision")
    return revision


def close_process(proc, deadline):
    proc.stdout.close()
    if proc.poll() is None:
        proc.terminate()
    try:
        proc.wait(timeout=max(0, deadline - clock()))
    except sp.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=0.25)


def builder(base, revision):
    run = "builder-" + uuid.uuid4().hex
    RESULTS.mkdir(exist_ok=True)
    file = RESULTS / (run + ".json")
    log = dict(cid=None, run=run, base=base, revision=revision, stop=None)
    save(file, log)
    print(file, file=sys.stderr, flush=True)
    log["cid"] = docker("create", "--init", "--pull=never", "--memory=1536m", "--memory-swap=1536m",
                        "--cpus=2", "--pids-limit=256", "--network=none", "--cap-drop=ALL",
                        "--security-opt=no-new-privileges", "--label", LABEL + "=" + run,
                        "--label", "sipper.bench.base=" + base, "--label", "sipper.bench.revision=" + revision,
                        "--env", "MIX_BUILD_ROOT=/build", "--env", "MIX_ENV=prod", "--env", "ERL_FLAGS=+S 2:2",
                        base, "sh", "-ec", "cd /src/bench && mix release --path /release --overwrite")
    save(file, log)
    return log["cid"]


def built(cid, image):
    info = inspect(cid)
    run = info["Config"]["Labels"][LABEL]
    if not re.fullmatch("builder-[0-9a-f]+", run) or not re.fullmatch("sha256:[0-9a-f]{64}", image):
        raise ValueError("invalid builder")
    file = RESULTS / (run + ".json")
    log = json.loads(file.read_text())
    verify_identity(info, log["cid"], log["run"])
    log.update(image=image, status="built")
    save(file, log)


def build_record(image, revision, base):
    for file in RESULTS.glob("builder-*.json"):
        log = json.loads(file.read_text())
        if (log.get("status") == "built" and log.get("image") == image and
                log["revision"] == revision and log["base"] == base):
            return log["run"]
    raise ValueError("no matching build record")


def trial(image, params, budget=300):
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", image):
        raise ValueError("pass an immutable local image ID")
    run = uuid.uuid4().hex
    RESULTS.mkdir(exist_ok=True)
    file = RESULTS / (run + ".json")
    with exclusive():
        check_host()
        start = clock()
        log = dict(cid=None, run=run, created_ns=time.time_ns(), image=image, config=params, output=[], errors=[],
                   samples=[], peak=0, stop=None,
                   kernel=platform.release(), cpu_model=re.search(r"model name\s+: (.+)", Path("/proc/cpuinfo").read_text())[1],
                   versions=(ROOT / ".tool-versions").read_text(), flags=FLAGS)
        proc = None
        original = None
        save(file, log)
        try:
            cid = log["cid"] = create(image, run, params)
            save(file, log)
            info = inspect(cid)
            isolation(info, cid, run)
            log["revision"] = provenance(info, image, params["profile"])
            log["base"] = info["Config"]["Labels"]["sipper.bench.base"]
            if params["profile"] != "preflight":
                log["builder"] = build_record(image, log["revision"], log["base"])
            proc = sp.Popen([*DOCKER, "start", "-ai", cid], stdin=sp.PIPE,
                            stdout=sp.PIPE, stderr=sp.STDOUT)
            consume(proc, log, start, start + budget - 10)
        except BaseException as error:
            original = error
            log["stop"] = str(error) or type(error).__name__
            raise
        finally:
            deadline = clock() + 5

            log["seconds"] = round(clock() - start, 3)
            failure = original
            for action in [
                lambda: proc.stdin.close() if proc else None,
                lambda: save(file, log),
                lambda: remove(log["cid"], run, deadline, file, log) if log["cid"] else None,
                lambda: close_process(proc, deadline) if proc else None,
            ]:
                try:
                    action()
                except Exception as error:
                    failure = failure or error
                    log["stop"] = log["stop"] or str(error) or type(error).__name__
                    log.setdefault("cleanup_error", str(error)[:400])
            print(file, flush=True)
            if failure and not original:
                try:
                    save(file, log)
                finally:
                    raise failure
        return log


def recover(file):
    with exclusive():
        log = json.loads(file.read_text())
        if file.resolve() != RESULTS / (log["run"] + ".json"):
            raise ValueError("unrecognized manifest")
        if not log["cid"]:
            found = docker("ps", "-aq", "--no-trunc", "--filter=label=" + LABEL + "=" + log["run"])
            if not re.fullmatch("[a-f0-9]{64}", found):
                raise ValueError("no unique matching orphan")
            log["cid"] = found
        info = inspect(log["cid"])
        verify_identity(info, log["cid"], log["run"])
        if info["State"]["Running"]:
            raise RuntimeError("wait for the orphan lease to expire")
        log["stop"] = log["stop"] or "orphan"
        remove(log["cid"], log["run"], clock() + 5, file, log)
