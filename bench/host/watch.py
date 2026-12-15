"""One trial. The local Docker CLI is the only bridge to the traffic namespace."""
import json
import os
import re
import select
import subprocess as sp
import time
import uuid
from pathlib import Path

from guard import LABEL, FLAGS, GIB, exclusive, stop, verify_identity

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "bench/results"
DOCKER = ["docker", "--host=unix:///var/run/docker.sock"]
clock = time.monotonic


def docker(*args):
    return sp.check_output([*DOCKER, *args], text=True, timeout=5).strip()


def inspect(cid):
    return json.loads(docker("inspect", "--type=container", cid))[0]


def check_host():
    if os.getenv("DOCKER_HOST") or os.getenv("DOCKER_CONTEXT"):
        raise ValueError("use the local default daemon")
    if os.cpu_count() < 2 or available() < 3 * GIB or pressure() > 1:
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


def counters(path):
    return {k: int(v) for k, v in (line.split() for line in path.read_text().splitlines())}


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
    required = dict(Memory=GIB, MemorySwap=GIB, NanoCpus=10**9, PidsLimit=256,
                    NetworkMode="none", ReadonlyRootfs=True, Privileged=False)
    if (any(h[k] != v for k, v in required.items()) or h.get("PortBindings") or
            h.get("Binds") or info["Mounts"] or h["LogConfig"]["Type"] != "none" or
            h["CapDrop"] != ["ALL"] or info["Config"]["User"] != "10001:10001"):
        raise ValueError("docker settings differ from manifest")


def create(image, run, params):
    return docker("create", "--pull=never", "--init", "-i", "--name=sipper-bench-" + run,
                  "--label", LABEL + "=" + run, "--memory=1g", "--memory-swap=1g",
                  "--cpus=1", "--pids-limit=256", "--network=none", "--read-only",
                  "--tmpfs=/tmp:rw,noexec,nosuid,size=32m", "--workdir=/tmp",
                  "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user=10001:10001",
                  "--log-driver=none", "-e", "ERL_CRASH_DUMP_BYTES=0", "-e", "ERL_FLAGS=" + FLAGS,
                  "-e", "BENCH_CONFIG=" + json.dumps(params), image,
                  "/usr/bin/python3", "-B", "/src/bench/host/gate.py")


def consume(proc, log, start, deadline):
    idle_before = idle()
    idle_start = clock()
    last = pulse = clock()
    event_file = None
    data = b""
    released = False
    finished = False
    next_sample = start
    size = 0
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
                        log["gate"] = msg
                        pid = inspect(log["cid"])["State"]["Pid"]
                        root = Path("/sys/fs/cgroup") / Path(f"/proc/{pid}/cgroup").read_text().strip().split("::")[1].lstrip("/")
                        if log["cid"] not in str(root):
                            raise RuntimeError("non-local cgroup")
                        event_file = (root / "memory.events").open()
                        event_file.read()
                        poll.register(event_file, select.POLLPRI)
                    elif "done" in msg and released:
                        if msg["done"] != 0:
                            raise RuntimeError(f"workload exit {msg['done']}")
                        finished = True
                        next_sample = 0
                    else:
                        log["output"].append(msg)
            now = clock()
            if now - pulse >= 2:
                raise RuntimeError("heartbeat")
            if event_file and now >= next_sample:
                snapshot = sample(root)
                snapshot["t"] = round(now - start, 3)
                if len(log["samples"]) >= 360:
                    log["samples"].pop(0)
                log["samples"].append(snapshot)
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
                if event_file and not released and now - idle_start >= 5:
                    if idle() - idle_before < now - idle_start or available() < 3 * GIB:
                        raise RuntimeError("insufficient idle headroom")
                    command = b"G"
                    released = True
                proc.stdin.write(command)
                proc.stdin.flush()
                last = now
        raise TimeoutError("trial deadline")
    finally:
        if event_file:
            event_file.close()


def remove(cid, run):
    state = inspect(cid)
    verify_identity(state, cid, run)
    if state["State"]["Running"]:
        docker("kill", cid)
        state = inspect(cid)
    docker("rm", cid)
    return {k: state["State"][k] for k in ("ExitCode", "OOMKilled", "Error")}


def trial(image, params, budget=300):
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", image):
        raise ValueError("pass an immutable local image ID")
    run = uuid.uuid4().hex
    RESULTS.mkdir(exist_ok=True)
    file = RESULTS / (run + ".json")
    with exclusive():
        check_host()
        start = clock()
        cid = create(image, run, params)
        log = dict(cid=cid, run=run, image=image, config=params, output=[], errors=[],
                   samples=[], peak=0, stop=None)
        proc = None
        try:
            file.write_text(json.dumps(log))
            info = inspect(cid)
            isolation(info, cid, run)
            log["revision"] = info["Config"]["Labels"]["sipper.bench.revision"]
            proc = sp.Popen([*DOCKER, "start", "-ai", cid], stdin=sp.PIPE,
                            stdout=sp.PIPE, stderr=sp.STDOUT)
            consume(proc, log, start, start + budget - 10)
        except BaseException as error:
            log["stop"] = str(error) or type(error).__name__
            raise
        finally:
            if proc and proc.poll() is None:
                try:
                    proc.stdin.close()
                    proc.wait(timeout=1)
                except (BrokenPipeError, sp.TimeoutExpired):
                    pass
            log["docker"] = remove(cid, run)
            if proc:
                proc.stdout.close()
                proc.stdin.close()
                proc.wait(timeout=2)
            log["seconds"] = round(clock() - start, 3)
            encoded = json.dumps(log, separators=(",", ":"))
            if len(encoded.encode()) > 1024 * 1024:
                log.update(stop="report overflow", samples=[], output=[])
                file.write_text(json.dumps(log))
                raise RuntimeError("report overflow")
            file.write_text(encoded)
            print(file, flush=True)
        return log


def recover(file):
    with exclusive():
        log = json.loads(file.read_text())
        if file.resolve() != RESULTS / (log["run"] + ".json"):
            raise ValueError("unrecognized manifest")
        if inspect(log["cid"])["State"]["Running"]:
            raise RuntimeError("wait for the orphan lease to expire")
        log["docker"] = remove(log["cid"], log["run"])
        log["stop"] = "orphan"
        file.write_text(json.dumps(log))
