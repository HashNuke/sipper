# Isolated Sipper benchmark

This is a standalone lab for local Linux with Docker Engine, cgroup v2,
Python 3.11+, GNU tar and the project's pinned mise installations.
Use the same installed SIPp build and toolchain across comparisons.
The offline packer targets a Debian-family installation with
`/usr/lib/locale/C.utf8`, system Python 3, SIPp and Hex 2.8.0.
Run from the repository root.

```sh
base=$(bench/pack)
image=$(bench/build "$base")
bench/run preflight "$image"
SIPPER_TEST_IMAGE=$image python3 -W error -m unittest discover bench/host
(cd bench && mix test test/bench_test.exs)
```

Pack once before measurements. This imports copies of local tool binaries
and runtime libraries. Keep the image local. The offline builder compiles
the OTP release in a separate container capped at one CPU and 1 GiB.
For harness development only, `bench/build "$base" --dev` allows edits.
Use a clean checkout for measurements.

Each trial uses a new read-only container and a private loopback network.
The host holds a nonblocking lock and rejects any surviving trial before
launch. A watchdog samples the cgroup, checks memory pressure and grants a
short lease over standard input. The controller waits for authorization
before starting the release and exits if the host disappears. The gate
waits for the final sample before exiting. Keep the host idle. A shared
CPU quota and memory limit reduce host impact but do not reserve resources.

The launcher writes a JSON manifest under `bench/results/`. After an
interruption wait for lease expiry. Run `bench/run recover PATH_TO_MANIFEST`
to inspect and remove a stopped orphan with a matching ID and label.
Never automatically retry a stopped run. No host ports, source mounts,
external peers, production credentials or RTP are needed.
