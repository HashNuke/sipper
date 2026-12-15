"""Inside the container. Traffic stays disabled until the host grants a lease."""
import hashlib
import json
import os
import select
import socket
import subprocess as sp
import sys
import time
from pathlib import Path

from guard import limits, FLAGS, parallelism


def report(**data):
    print(json.dumps(data, separators=(",", ":")), flush=True)


def check():
    root = Path("/sys/fs/cgroup")
    settings = {key.replace(".", "_"): (root / key).read_text().strip()
                for key in ("cpu.max", "memory.max", "memory.swap.max", "pids.max")}
    settings["interfaces"] = [name for _, name in socket.if_nameindex()]
    limits(**settings)
    if os.getuid() != 10001 or not os.statvfs("/").f_flag & os.ST_RDONLY:
        raise ValueError("unconfined environment")
    if not os.access("/tmp", os.W_OK):
        raise ValueError("unwritable scratch space")
    if os.environ.get("ERL_FLAGS") != FLAGS:
        raise ValueError("bad schedulers")
    version = Path("/otp/releases/28/OTP_VERSION").read_text().strip()
    if f"erlang {version}" not in Path("/src/.tool-versions").read_text().splitlines():
        raise ValueError("toolchain mismatch")
    hashes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
              for p in Path("/src/bench/scenarios").glob("*.xml")}
    report(ready=settings, allowed_cpus=parallelism(os.sched_getaffinity(0)), otp=version, scenarios=hashes,
           sipp_sha256=hashlib.sha256(Path("/bin/sipp").read_bytes()).hexdigest(),
           peer=sp.run(["sipp", "-v"], capture_output=True,
                                      text=True, timeout=1).stdout.strip().splitlines()[0])


def forward(line):
    try:
        report(result=json.loads(line))
    except ValueError:
        report(diagnostic=line.decode(errors="replace")[:200])


def main():
    report(pulse=True)
    check()
    lease = time.monotonic()
    child = None
    pulse = 0
    inputs = [0]
    pending = b""
    done = False
    while time.monotonic() - lease < 2:
        if time.monotonic() >= pulse:
            report(pulse=True)
            pulse = time.monotonic() + 0.4
        if child and len(inputs) == 1 and not done and child.poll() is not None:
            report(done=child.returncode)
            done = True
        for fd in select.select(inputs, [], [], 0.1)[0]:
            data = os.read(fd, 16384)
            if fd:
                if not data:
                    inputs.remove(fd)
                    if pending:
                        forward(pending)
                    continue
                pending += data
                while b"\n" in pending:
                    line, pending = pending.split(b"\n", 1)
                    forward(line)
                if len(pending) > 262144:
                    raise RuntimeError("child output overflow")
                continue
            if not data or b"!" in data:
                if child and child.poll() is None:
                    child.terminate()
                sys.exit(70)
            lease = time.monotonic()
            if done and b"X" in data:
                sys.exit(child.returncode)
            if b"G" in data and not child:
                child = sp.Popen(["/release/bin/sipper_bench", "eval", "SipperBench.run()"],
                                 stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.STDOUT)
                inputs.append(child.stdout.fileno())
    sys.exit(70)


if __name__ == "__main__":
    main()
