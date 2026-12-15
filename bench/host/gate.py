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

from guard import limits, FLAGS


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
    if os.environ.get("ERL_FLAGS") != FLAGS:
        raise ValueError("bad schedulers")
    version = Path("/otp/releases/28/OTP_VERSION").read_text().strip()
    if f"erlang {version}" not in Path("/src/.tool-versions").read_text().splitlines():
        raise ValueError("toolchain mismatch")
    hashes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
              for p in Path("/src/bench/scenarios").glob("*.xml")}
    report(ready=settings, otp=version, scenarios=hashes, peer=sp.run(["sipp", "-v"], capture_output=True,
                                      text=True, timeout=1).stdout.strip().splitlines()[0])


def main():
    check()
    lease = time.monotonic()
    child = None
    done = False
    pulse = 0
    while time.monotonic() - lease < 2:
        if time.monotonic() >= pulse:
            report(pulse=True)
            pulse = time.monotonic() + 0.4
        if child and not done and child.poll() is not None:
            report(done=child.returncode)
            done = True
        if select.select([0], [], [], 0.1)[0]:
            data = os.read(0, 4096)
            if not data or b"!" in data:
                break
            lease = time.monotonic()
            if done and b"X" in data:
                sys.exit(child.returncode)
            if b"G" in data and not child:
                child = sp.Popen(["/release/bin/sipper_bench", "eval", "SipperBench.run()"],
                                 stdin=sp.DEVNULL)
    if child and child.poll() is None:
        child.terminate()
    sys.exit(70)


if __name__ == "__main__":
    main()
