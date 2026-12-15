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
the OTP release in a separate container with the same frozen limits as each trial.
Docker gets two CPUs, 1536 MiB of memory, no swap and 256 PIDs.
The release uses two online normal BEAM schedulers, one dirty CPU
scheduler and one dirty I/O scheduler. Sample both normal schedulers
and exclude dirty scheduler ticks. Require four available logical CPUs,
two idle CPU equivalents over five seconds and 3 GiB available memory
before traffic. Stop at 90% of the memory or PID limit.
For harness development only, `bench/build "$base" --dev` allows edits.
Use a clean checkout for measurements.

Each trial uses a new read-only container and a private loopback network.
The host holds a nonblocking lock and rejects any surviving trial before
launch. A watchdog samples the cgroup, checks memory pressure and grants a
short lease over standard input. The controller waits for authorization
before starting the release and exits if the host disappears. The gate
waits for the final sample before exiting. Keep the host idle. A shared
CPU quota and memory limit reduce host impact but do not reserve resources.

The launcher writes a JSON manifest under `bench/results/`. When the
idle check runs, the manifest and compact report record `headroom`.
Divide `idle_seconds` by `elapsed` for spare CPU equivalents and
compare `available` (bytes) with 3 GiB. These are the readings used
to decide whether to release traffic, including on refusal. After an
interruption wait for lease expiry. Run `bench/run recover PATH_TO_MANIFEST`
to inspect and remove a stopped orphan with a matching ID and label.
Never automatically retry a stopped run. No host ports, source mounts,
external peers, production credentials or RTP are needed.

Preflight accepts a development image. Measurements require an image
built from the clean current commit. The only Mix dependency is the
in-tree Sipper path, pinned by that commit. There are no external Mix
packages to lock for production here. The manifest includes both image
IDs, tool versions, SIPp checksum, CPU and kernel. The host checks both
Docker's configuration and the live cgroup.

If pressure crosses a threshold, the launcher closes the lease immediately
and the gate terminates the workload. Emergency shutdown can interrupt
dialogs. The host has a single five-second cleanup budget. If the daemon
is unavailable, keep the manifest and recover after it returns. A stopped
trial is never a capacity measurement.

The builder prints a separate recovery manifest on stderr before
creation. If interrupted, let compilation finish and use the same
recovery command for a stopped builder. The gate checks live interfaces
inside the container. Host checks use Docker network settings.

For measurements, keep the completed builder manifest beside the trial
manifests. The launcher checks its revision, base and committed image ID
against the trial. A normal build removes the builder on exit. Only use
recovery if the builder survives an interrupted shell.

## Loopback calls

Run each command separately on an idle host. Each has a 150 s limit.
The launcher prints the local manifest path even on failure. Investigate
any error before starting the next trial. Repeat the two ordinary profiles
from fresh containers with the same image.

```sh
bench/run smoke "$image"
bench/run inbound "$image"
bench/run delay "$image"
bench/run stall "$image"
bench/run noack "$image"
```

The two ordinary profiles schedule 30 calls at one per second. Each
successful dialog lasts two seconds before the caller hangs up. SIPp
runs on private UDP port 5068. The outbound peer echoes a unique URI
token in its tag and opaque answer. The inbound peer includes its token
in From and the offer. Each temporary owner matches the selected call
or invitation and terminal event. SIPp records a short identity row
only after successful signaling. The runner joins those rows to the
owners, checks unique local correlations and waits for retained state
to retire before closing. The private files disappear with the container.

The delay control adds 200 ms to three outbound answers. The stall
control pauses after the first of six scheduled starts and must lose
two slots. The missing ACK control expects one accepted invitation,
repeated successes on the wire, zero connections, an ACK timeout
and confirmed BYE cleanup. A detected stall or absent ACK must report
`clean=false` even though the control itself succeeds. Timings use local
monotonic milliseconds. Null percentiles indicate too few observations.
These small samples check the harness and cannot establish capacity.

SIPp summaries include cumulative failures for unexpected messages,
receive timeouts and send timeouts. These are detail counters within
peer failures. Do not add them to the call totals. The managed rate
owner records provisional responses other than 100 under
`failures.unexpected_provisional`. The attempt is censored because
no terminal outcome has been observed. Final error statuses count as
failed attempts under `failures.unexpected_setup_response` or
`failures.unexpected_teardown_response` (including a 481 on BYE).
Older summaries lack these details.

## Fixed-rate trials

Build once from a clean checkout and keep the builder record with the
trial files. Use the same image for every point. Start with short
diagnostic runs. The following commands each launch a separate container.

```sh
bench/run idle "$image" --duration 10
bench/run driver "$image" --duration 10 --rate 1
bench/run peer "$image" --duration 10 --rate 1
bench/run outbound "$image" --duration 10 --rate 1
```

The driver checks whether the schedule itself can keep up. The peer
control uses an independent UDP caller with fixed synthetic addresses,
CSeq values and dialog checks. It drives the same SIPp server as the
managed profile. All participants share two CPUs. CPU, memory, datagram
errors and pressure should be interpreted together. The ten-second
profiles have no measured cohort and cannot establish capacity.

After smoke and the independent controls pass, use `bench/sweep "$image"`
to run the floor at 1 start/s. A single invocation tests one point.
It runs a driver and peer control, then up to three outbound trials in
fresh containers. Each has a 300 s deadline and 5 s between trials.
Review each result before continuing. To resume, append the completed
manifest paths in their original order to the same command. Keep every
failed and inconclusive manifest. Never resume from an aborted control
as if it had passed. The latest qualification of each kind must pass.
The launcher checks the supplied manifests against every 180 s load
trial for this image in creation order. After inspecting an interruption,
include its path and pass `--inconclusive RUN_ID` at the end of each
resume command. Keep the original results directory intact. A watchdog
stop, cleanup failure or diagnostic invalidates the run even if its final
row shows a failed point. You can exclude that run once. A valid,
uninterrupted measured failure must stay in the search. List every
excluded run in the report with its reason and final row, or state that
no row was produced. Allow at most one acknowledged inconclusive trial
per load profile and rate across all causes, including unhealthy controls.
A second ends that search. An owner timeout without confirmed terminal
evidence is censored. An incomplete inventory blocks replay for that
image. The container gate also checks CPU affinity before traffic.

Rates bisect the interval between a demonstrated pass and the lowest
failure, starting with 101 as the exclusive upper sentinel. The search
stops at adjacent bounds. A failure at the floor gives no demonstrated
operating point. A pass at 100 establishes a lower bound. Keep a log
of elapsed time and stop after four points or two hours per batch.
For a passing point, all three trials must pass. Each lasts 180 s plus
startup and drain. The first 60 s warm the runtime. Later calls remain
in their start cohort through teardown. Every scheduled start must
complete cleanly, at most 1% of measured starts may exceed 500 ms to
connection and mean outstanding calls in the last 30 s must be within
one call above the first 30 s. Treat absent evidence and unhealthy
controls as inconclusive. A miss under healthy controls identifies a
limit of the combined workload.

`bench/report FILE ...` prints compact JSON lines for comparison.
Counters in each measurement window include first, last, min, max,
sum and sample count. Use differences for cumulative CPU ticks,
scheduler busy and total time, reductions and GC counters. Use the sum
divided by count for mean visible backlog. BEAM memory and RSS are
in bytes. CPU ticks come from Linux procfs. Worker queue length samples
one tracked worker. The watchdog retains the first 320 and last 420
samples in longer trials. Reports omit local paths and raw diagnostic
strings. Inspect the original local manifest for failures.

### Evidence required for the search

Run preflight, the five loopback profiles above and both fault trials
below on the search image. Review failures before continuing. Each fault
trial runs for 180 s plus retirement, with a 300 s deadline.

```sh
bench/run rate_stall "$image" --duration 180
bench/run rate_delay "$image" --duration 180
```

The stall holds the dispatch loop across two slots while continuing
to sample. The delay scenario returns 100 Trying before waiting 550 ms
to send a success. Both must classify as a measured failure. They are
qualification evidence only and never update the search bounds.
SIPp records two clock ticks per INVITE in the capped scratch directory
to measure time from receipt to the send step. These ticks exclude kernel
queueing. The independent caller separately measures scheduled start
through connection, including socket setup. Require scheduled connection
latency below 500 ms during the measured control window, SIPp service time
below 500 ms across all calls and no missed slots. Probe work runs outside
the dispatcher. An overdue sample or probe taking 500 ms aborts the trial.
The 90 s drain budget allows 41 s to terminal events, 6 s for the
peer, 34 s for retirement, 5 s for close and a 4 s margin. The 33 s
teardown window starts before synchronous hangup. Report
censored attempts separately. Incomplete evidence leaves both bounds
unchanged. Retain all trial paths including inconclusive runs.

## Compare resident calls

Use a clean image and preflight it. Each command runs one fresh container
with a 300 s deadline. For example, collect an idle sample and then hold
100 established dialogs across ten accounts.

```sh
bench/run residency "$image" --accounts 10 --calls 0
bench/run residency "$image" --accounts 10 --calls 100
```

Collect idle baselines for 1, 10 and 100 accounts. On one account compare
100, 1, 200, 10 and 50 calls in that order. Then compare 100 calls on
10 and 100 accounts. Repeat each loaded point three times. Dispatch one
call every 100 ms and wait until the INVITE transactions and retained ACKs
expire. Allow 60 s for setup including the 20 s maximum ramp. Sample 60
times at one-second intervals during a 60 s hold. Pace hangups at the same
rate and allow the ordinary 90 s drain after the last slot. The longest
schedule is 260 s including the startup and export allowances. A missed
slot, unexpected termination or retained setup state invalidates the run.
Compare each plateau with its own idle baseline. Keep peer RSS separate
from the BEAM and report current allocator carrier bytes separately from
live BEAM memory. These measures overlap and must not be added.

## Soak

Use separate 2,100 s trials with `--duration 1800` for `idle` and
`outbound` at half the highest demonstrated clean integer rate, rounding
down. If that gives zero, record the missing soak. Compare the first
and last 300 scheduled seconds, retaining the middle interval separately.
Use the latency histograms under `cohorts` and runtime statistics under
`windows`. The retirement snapshot precedes administrative close.

Use `bench/report --residency FILE ...` with the three idle baselines
and 21 loaded manifests to validate the image, runtime, peer, watchdog
and comparison counts together. Estimate marginal BEAM bytes per dialog
from differences between loaded plateaus on one account. The estimate
includes the application owner and measurement tasks. Idle trials omit
SIPp, so container differences from idle also include the peer and
scratch files. Compare allocator carrier totals separately.

Use `bench/report --soak IDLE_FILE OUTBOUND_FILE` to check the pinned
pair, complete five-minute windows, losses by scheduled cohort and
pre-close retirement counts. The ring keeps the first 320 and last 420
watchdog samples. It tracks gaps across the entire run. Timer checks
cover the owning transaction, answer, binding and call records. The
benchmark does not enumerate VM timers.

Run preflight, both smoke directions and the five fault controls on
the exact image before starting a residency or soak trial. Use a fresh
measurement image for these phases. Keep the earlier rate discovery
image separate. Supply all manifests for the selected phase in creation
order, including any interrupted run. For residency start with the
1, 10 and 100 account idle trials in order. Then take the three loaded
repeats together at each point in the stated order. For soak run idle
before loaded. An interruption permits one explicit repeat at that
position. Preserve its last row and reason in the report. Record a
retirement timeout as an unexplained retention finding even though it
aborts the run. A passing soak checks completeness, losses and cleanup.
Report latency, backlog and allocator trends separately.

Container memory includes file pages charged to this cgroup. RSS may
count shared mappings in more than one process. Compare sampled
anonymous and file charges separately and avoid adding RSS values
to estimate the container total.

For residency report shared memory separately. The cgroup file charge
already includes shmem, including SIPp scratch files on tmpfs. Use anonymous
memory and BEAM deltas for dialog estimates. Do not add shmem to file.

## Diagnostics

Use a separate batch after reproducing a bottleneck. All profiles install
an OTP long message queue monitor at 4,096 messages. Threshold notification
is asynchronous, so a queue can briefly exceed the threshold before abort.
The release owns the isolated VM for the duration of a trial.

Qualify the image before running fixtures. Complete residency and soak
before adding diagnostic controls to that image. Run `bench/run driver
IMAGE --rate 88 --duration 180` and the corresponding `peer` control
once each, in that order, before the matched diagnostic series.

Run `bench/run fixtures IMAGE` to measure 10,000 iterations per fixed
operation. The allocation pass runs separately from clock and reduction
measurements. For a matched signaling comparison, run
`bench/run diagnostic IMAGE --rate 88 --mode plain` or switch the mode
to `timed`. Keep the same rate and image across all six fresh containers.
Use plain, timed, timed, plain, plain, timed in that order. The timed
mode records OTP function call counts and time plus the five largest
observed mailbox samples. Initial calls can be generic OTP entry points.

Run `bench/report --diagnostic FILE ...` in creation order. Keep the
watchdog enabled on both sides. Report failed and interrupted trials
separately. A reconciled failure stays in the comparison. An interruption
invalidates the series. If median completion rate or median p95 scheduled latency
moves by more than 5%, exclude the instrumented measurements from the
baseline. These probes cannot establish an independent Sipper ceiling.

The example 88 starts/s and provisional 47 starts/s soak target come
from earlier measurements on `b9fcbe7`, which passed at 94 starts/s.
They are inputs for a new experiment. Requalify each new image. Report
its results separately from historical rates.

Print each batch schedule and deadline before launching. Budget the
two diagnostic headroom controls separately, up to 610 seconds with a
cooldown. Run fixtures separately. Split the six matched diagnostic
trials into two explicit batches of three (plain/timed/timed followed
by plain/plain/timed), each bounded at 915 seconds including cooldowns.
Check the recorded output and scan coverage between runs. Keep the
whole inventory on one image. To replay earlier residency or soak
results after diagnostics, keep the full archive in `bench/results`.
The reporter checks qualification before the first supplied trial
and checks all attempts for the selected phase.

### ACK retirement evidence

The endpoint probe counts cached ACKs and INVITE groups separately.
A baseline without the index reports zero groups. Both counts must
reach zero for drain and remain zero throughout a residency plateau.
Replay older soak and residency manifests with their original benchmark
revision because those reports lack the group count.
