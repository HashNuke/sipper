"""Conservative classification for the bounded two-CPU campaign."""
from guard import binary_point


DRAIN = dict(terminal=41000, peer=47000, retirement=81000, close=86000, limit=90000)


def reconciled(row):
    peer = row["peer"]
    planned = row["duration"] * row["rate"]
    lost = row["missed"] + row["rejected"] + sum(row["failures"].values())
    if (row["scheduled"] != planned or row["completed"] + lost != planned or
            row["started"] != planned - row["missed"] - row["rejected"] or
            row["censored"] or row["drain_ms"] > DRAIN["limit"] or
            not row["started"] >= row["admitted"] >= row["connected"] >= row["completed"] or
            row["admitted"] != row["completed"] + row["failed_terminal"] or
            row["measured_lost"] > lost):
        return False
    if row["duration"] == 180:
        for name,n in (("warm",60),("first",30),("middle",60),("last",30)):
            if row["windows"][name]["visible"]["n"] != n:
                return False
        if row["profile"] != "driver":
            timing = row["measured"]["scheduled"]
            if timing["count"] + row["measured_lost"] != 120 * row["rate"]:
                return False
    if row["profile"] == "driver":
        return True
    return (peer["first_invites"] == peer["success"] + peer["failed"] == row["admitted"]
            and peer["service"]["count"] == peer["first_invites"]
            and peer["success"] == row["completed"] and peer["failed"] == row["failed_terminal"]
            and (peer["status"] == 0 or (peer["status"] == 1 and peer["failed"] > 0)))


def verdict(row):
    """Call only after confirming independent driver and peer controls."""
    try:
        if (row["duration"] != 180 or row["profile"] not in ("outbound","rate_stall","rate_delay")
                or not row["retired"] or not reconciled(row)):
            return "inconclusive"
        first, last = (row["windows"][k]["visible"] for k in ("first", "last"))
        timing = row["measured"]["scheduled"]
        if (row["missed"] or row["rejected"] or row["failures"] or any(row["udp"].values())
                or row["peer"]["retransmissions"] or last["sum"] - first["sum"] > 30
                or timing["over500"] * 100 > timing["count"]):
            return "fail"
        return "pass"
    except (KeyError,TypeError):
        return "inconclusive"


def next_rate(history):
    points = {}
    pending = []
    for rate, outcomes in history.items():
        if not 1 <= rate <= 100 or not 1 <= len(outcomes) <= 3:
            raise ValueError("invalid point")
        if outcomes == ["pass"] * 3:
            points[rate] = "pass"
        elif outcomes == ["pass"] * (len(outcomes)-1) + ["fail"]:
            points[rate] = "fail"
        elif outcomes == ["pass"] * len(outcomes):
            pending.append(rate)
        else:
            raise ValueError("stop and inspect inconclusive evidence")
    candidate = binary_point(points)
    if pending and pending != [candidate]:
        raise ValueError("unexpected partial point")
    return candidate


def schedule(profile, rate, duration):
    fault = profile in ("rate_delay","rate_stall") and rate == 1 and duration == 180
    if not fault and (profile not in ("outbound", "peer", "driver", "idle") or not 1 <= rate <= 100):
        raise ValueError("unsupported campaign profile")
    if duration not in (10, 180, 1800):
        raise ValueError("unsupported measurement window")
    budget = 2100 if duration == 1800 else 300
    drain = DRAIN["limit"] // 1000
    if 15 + duration + drain + 15 > budget:
        raise ValueError("schedule cannot fit")
    return dict(profile=profile, rate=rate, duration=duration), budget


def healthy(row):
    if row["profile"] not in ("driver", "peer"):
        return False
    if not reconciled(row):
        return False
    lag = row["all"]["lag"]
    n = row["scheduled"]
    if (n != row["rate"] * row["duration"] or row["completed"] != n or row["missed"] or row["rejected"] or row["failures"] or
            any(row["udp"].values()) or not row["retired"] or
            lag["count"] != n or lag["max"] * row["rate"] >= 1000):
        return False
    if row["profile"] == "driver":
        return True
    peer = row["peer"]
    timing = row["measured" if row["duration"] == 180 else "all"]["scheduled"]
    return (timing["max"] < 500 and peer["service"]["max"] < 500
            and peer["first_invites"] == peer["success"] == n
            and peer["failed"] == peer["retransmissions"] == 0)


def soak_samples(log):
    samples = log["samples"]
    stats = log["sampling"]
    return (len(samples) == 740 and stats["count"] >= 1750
            and 0 < stats["min_gap"] <= stats["max_gap"] < 2
            and samples[0]["t"] <= 8 and samples[319]["t"] >= log["release"] + 300
            and samples[320]["t"] <= log["release"] + 1500 and samples[-1]["t"] >= log["release"] + 1800
            and 0 <= log["seconds"] - samples[-1]["t"] <= 3)


def verify(log):
    samples = log["samples"]
    gate = log["gate"]
    ready = gate["ready"]
    duration = log["config"].get("duration")
    if duration == 1800:
        gaps_ok = soak_samples(log)
    else:
        gaps_ok = all(0 < b["t"] - a["t"] < 2 for a,b in zip(samples,samples[1:]))
    if (not gate["scenarios"] or not gate["sipp_sha256"] or
            ready != {"cpu_max":"200000 100000","memory_max":"1610612736",
                      "memory_swap_max":"0","pids_max":"256","interfaces":["lo"]} or
            samples[0]["t"] > 8 or samples[-1]["t"] < (180 if duration else 60) or
            log["seconds"] - samples[-1]["t"] > 3 or
            not gaps_ok or
            any(s["events"].get(k,0) for s in samples for k in ("oom","oom_kill","max")) or
            (duration and log["output"][1]["drain_budget"] != DRAIN)):
        raise ValueError("incomplete watchdog, isolation or budget evidence")
    return (log["revision"],log["builder"],log["base"],gate,log["flags"],log["versions"],log["cpu_model"],log["kernel"])



def validated_history(logs, image):
    """Replay the chosen reports in order. Never merge across images."""
    history = {}
    seen = set()
    containers = set()
    pin = None
    controls = set()
    for log in logs:
        if (log["run"] in seen or log["image"] != image or log["stop"] or log["errors"] or
                log["docker"]["ExitCode"] or log["docker"]["OOMKilled"]):
            raise ValueError("duplicate, failed or mismatched trial")
        try:
            actual = verify(log)
            if (pin and pin != actual) or log["cid"] in containers:
                raise ValueError("mismatched pin or reused container")
            pin = actual
            containers.add(log["cid"])
        except (KeyError,IndexError,TypeError) as exc:
            raise ValueError("missing trial evidence") from exc
        seen.add(log["run"])
        row = log["output"][-1]
        rate, profile = row["rate"], row["profile"]
        if (rate != next_rate(history) or row["duration"] != 180 or
                log["config"] != schedule(profile,rate,180)[0]):
            raise ValueError("unexpected rate, profile or duration")
        if profile in ("driver", "peer"):
            if not healthy(row) or (rate,profile) in controls:
                raise ValueError("missing headroom or duplicate control")
            controls.add((rate,profile))
        elif profile == "outbound" and {(rate,"driver"),(rate,"peer")} <= controls:
            status = verdict(row)
            if status == "inconclusive":
                raise ValueError("inconclusive trial")
            history.setdefault(rate,[]).append(status)
        else:
            raise ValueError("missing controls")
    return history, controls


def detected(row):
    if verdict(row) != "fail":
        return False
    if row["profile"] == "rate_stall":
        return row["missed"] == row["measured_lost"] == 2 and row["completed"] == row["scheduled"]-2
    timing = row["measured"]["scheduled"]
    return (row["profile"] == "rate_delay" and timing["over500"] == timing["count"]
            and timing.get("p50",0) >= 500 and row["completed"] == row["scheduled"])


def qualifications(logs, image):
    required = {"preflight", "smoke", "inbound", "stall", "delay", "noack", "rate_stall", "rate_delay"}
    passed = {}
    containers = set()
    for log in logs:
        profile = log.get("config",{}).get("profile")
        if profile not in required or log.get("image") != image or log.get("stop"):
            continue
        if (log["errors"] or log.get("docker",{}).get("ExitCode") != 0 or log["docker"]["OOMKilled"]
                or log["cid"] in containers or len(log["samples"]) < 5):
            continue
        containers.add(log["cid"])
        rows = log["output"]
        if profile == "preflight":
            valid = rows[0]["schedulers"] == 2
        elif profile.startswith("rate_"):
            verify(log)
            valid = detected(rows[-1])
        else:
            summary = rows[-2]
            expected = {"stall":4,"delay":3,"noack":1}.get(profile,30)
            valid = (rows[-1]["retired"] and summary["unique"] == summary["completed"] == expected
                     and summary["peer"]["first_invites"] == expected and
                     (summary["clean"] if expected == 30 else summary["fault_detected"]))
        if valid:
            passed[profile] = log["run"]
    if required - passed.keys():
        raise ValueError(f"missing same-image controls {sorted(required-passed.keys())}")
    return passed


def inventory(reports, image, selected):
    """Use the latest qualification and account for every formal load attempt."""
    candidates = []
    for log in reports:
        if log.get("image") != image:
            continue
        if log.get("status") == "built" and log["run"].startswith("builder-"):
            continue
        if not log.get("config", {}).get("profile") or not isinstance(log.get("created_ns"), int):
            raise ValueError(f"incomplete manifest {log.get('run')}")
        candidates.append(log)
    ordered = sorted(candidates, key=lambda log: log["created_ns"])
    latest = {}
    loads = []
    for log in ordered:
        config = log["config"]
        profile = config["profile"]
        if profile in ("driver", "peer", "outbound") and config["duration"] == 180:
            loads.append(log)
        else:
            latest[profile] = log
    if loads != selected:
        raise ValueError(f"resume in creation order using every load manifest {[r['run'] for r in loads]}")
    return list(latest.values())


def resume(logs, image, acknowledged):
    """Require explicit inspection of interruptions. Never skip a measured result."""
    pending = set(acknowledged)
    accepted = []
    excluded = set()
    for log in logs:
        if log["run"] in pending:
            config = log["config"]
            row = (log["output"] or [{}])[-1]
            interrupted = (log.get("stop") or log["errors"] or log.get("cleanup_error")
                           or log["docker"]["ExitCode"] or log["docker"]["OOMKilled"])
            if not interrupted:
                if config["profile"] == "outbound":
                    if verdict(row) != "inconclusive":
                        raise ValueError("cannot omit a measured point")
                else:
                    if healthy(row):
                        raise ValueError("cannot omit a healthy control")
            key = (config["profile"], config["rate"])
            if key in excluded:
                raise ValueError("repeated inconclusive trial, stop and investigate")
            excluded.add(key)
            pending.remove(log["run"])
        else:
            accepted.append(log)
    if pending:
        raise ValueError("unknown interruption")
    return validated_history(accepted, image)


def residency(accounts, calls):
    allowed = {1: (0, 100, 1, 200, 10, 50), 10: (0, 100), 100: (0, 100)}
    if calls not in allowed.get(accounts, ()):
        raise ValueError("unsupported residency point")
    return dict(profile="residency", accounts=accounts, calls=calls), 300


def plateau(params, row):
    """Check all sixty samples, including the matching no-call baseline."""
    try:
        calls = params["calls"]
        stats = row["samples"]
        peer = row["peer"]
        if (row["profile"] != "residency" or row["accounts"] != params["accounts"]
                or row["completed"] != calls or not row["retired"]
                or not 60000 <= row["plateau_ms"] < 60500
                or row["teardown_ms"] + row["drain_ms"] > calls * 100 + 90000):
            return False
        for key in ("calls","dialogs","managed","owner_monitors","acks","ack_groups","by_ref","transactions","pending","udp_pins","owed_answers"):
            target = calls if key in ("calls","dialogs","managed","owner_monitors") else 0
            if stats[key]["min"] != target or stats[key]["max"] != target:
                return False
        if (any(metric["n"] != 60 for metric in stats.values()) or
                any(stats[k]["min"] < 0 for k in ("container_anon","container_file","container_shmem")) or
                any(stats[k]["min"] <= 0 for k in ("beam","rss","carriers","container")) or
                any(stats[k]["max"] >= 4096 for k in ("account_queue","endpoint_queue","worker_queue")) or
                max(stats["late"]["max"], stats["probe_ms"]["max"]) >= 500):
            return False
        if calls == 0:
            return peer is None
        return (stats["peer_rss"]["min"] > 0 and
                peer["first_invites"] == peer["success"] == peer["service"]["count"] == calls and
                peer["status"] == peer["failed"] == peer["retransmissions"] == 0)
    except (KeyError, TypeError):
        return False


def verify_residency(log):
    try:
        if (log["errors"] or log["stop"] or log["docker"]["ExitCode"] or
                log["docker"]["OOMKilled"] or not plateau(log["config"],log["output"][-1])):
            raise ValueError("incomplete plateau evidence")
        if log["samples"][-1]["t"] < log["release"] + 60:
            raise ValueError("incomplete residency coverage")
        return (log["image"], *verify(log))
    except (KeyError, IndexError, TypeError) as error:
        raise ValueError("incomplete residency manifest") from error


def comparison(logs):
    """Include every sample in the supplied, ordered residency comparison."""
    seen = set()
    pin = None
    points = {}
    for log in logs:
        actual = verify_residency(log)
        if (pin and pin != actual) or log["cid"] in seen:
            raise ValueError("incompatible image, settings or repeated container")
        pin = actual
        seen.add(log["cid"])
        key = log["config"]["accounts"], log["config"]["calls"]
        points.setdefault(key, []).append(log["run"])
    for accounts,calls in [(1,n) for n in (100,1,200,10,50)] + [(10,100),(100,100)]:
        if (accounts,0) not in points or len(points.get((accounts,calls),[])) != 3:
            raise ValueError(f"missing baseline or repeats for {accounts} accounts, {calls} calls")
    return points


def soak_verdict(row):
    """Attribute completed and lost calls to their scheduled 5/20/5-minute cohorts."""
    try:
        if row["duration"] != 1800 or not row["retired"]:
            return "inconclusive"
        idle = row["profile"] == "idle"
        if not idle and (row["profile"] != "outbound" or not reconciled(row)):
            return "inconclusive"
        losses = row["cohort_lost"]
        for key,seconds in (("first",300),("middle",1200),("last",300)):
            window = row["windows"][key]
            if window["visible"]["n"] != seconds or window["carriers"]["n"] != seconds:
                return "inconclusive"
            if idle:
                if window["visible"]["max"] or window["calls"]["max"]:
                    return "fail"
            else:
                count = row["cohorts"].get(key,{}).get("scheduled",{}).get("count",0)
                if count + losses.get(key,0) != seconds * row["rate"]:
                    return "inconclusive"
        lost = row["missed"] + row["rejected"] + sum(row["failures"].values())
        if sum(losses.values()) != lost:
            return "inconclusive"
        if idle and (row["scheduled"] or row["completed"] or row["peer"] is not None):
            return "inconclusive"
        if lost or any(row["udp"].values()) or (not idle and row["peer"]["retransmissions"]):
            return "fail"
        return "pass"
    except (KeyError, TypeError):
        return "inconclusive"


RETAINED = ("calls","invitations","bindings","by_ref","transactions","entries","dialogs",
            "managed","acks","ack_groups","pending","owner_monitors","owed_answers","udp_pins","transfers")


def soak_pair(idle, load):
    if (idle["image"] != load["image"] or idle["cid"] == load["cid"]
            or idle["run"] == load["run"] or verify(idle) != verify(load)
            or idle["config"]["rate"] != load["config"]["rate"]):
        raise ValueError("unmatched soak baseline")
    for profile, log in [("idle", idle), ("outbound", load)]:
        row = log["output"][-1]
        retirement = [r for r in log["output"] if "retirement" in r]
        if (log["errors"] or log["stop"] or log["docker"]["OOMKilled"] or log["docker"]["ExitCode"]
                or log["config"] != schedule(profile, row["rate"], 1800)[0] or row["profile"] != profile
                or len(retirement) != 1 or retirement[0]["carriers"] <= 0
                or any(retirement[0]["retirement"].get(k) != 0 for k in RETAINED)
                or soak_verdict(row) != "pass"):
            raise ValueError(f"incomplete {profile} soak or retained state")
    return [idle["run"], load["run"]]


def formal_inventory(reports, selected, phase):
    """Require the full ordered record, including stops before traffic."""
    if not selected or phase not in ("residency","soak"):
        raise ValueError("specify a complete comparison")
    image = selected[0]["image"]
    candidates = []
    for log in reports:
        if log.get("image") != image or log.get("status") == "built":
            continue
        if not log.get("config") or not isinstance(log.get("created_ns"),int):
            raise ValueError("incomplete trial manifest")
        config = log["config"]
        if phase == "residency" and config["profile"] == "residency":
            candidates.append(log)
        if phase == "soak" and config.get("duration") == 1800 and config["profile"] in ("outbound","idle"):
            candidates.append(log)
    if sorted(candidates,key=lambda log: log["created_ns"]) != selected:
        raise ValueError("include every attempt in creation order")
    if phase == "residency":
        matrix = [(1,n) for n in (100,1,200,10,50)] + [(10,100),(100,100)]
        points = [(a,0) for a in (1,10,100)] + [p for p in matrix for _ in range(3)]
        expected = [residency(*point)[0] for point in points]
    else:
        expected = [schedule(p,selected[0]["config"]["rate"],1800)[0] for p in ("idle","outbound")]
    accepted = []
    skipped = set()
    for log in selected:
        index = len(accepted)
        if index >= len(expected) or expected[index] != log["config"]:
            raise ValueError("unexpected comparison point or repeat")
        if log["stop"] or log["errors"]:
            if index in skipped:
                raise ValueError("repeated interruption")
            skipped.add(index)
        else:
            accepted.append(log)
    if len(accepted) != len(expected):
        raise ValueError("incomplete comparison")
    return accepted


def diagnostic(mode, rate):
    if mode not in ("plain", "timed") or not 1 <= rate <= 100:
        raise ValueError("use a matched plain or timed trial at 1..100 starts/s")
    return dict(profile="diagnostic", mode=mode, rate=rate, duration=180), 300


def instrumentation_bound(plain, timed):
    from statistics import median
    if len(plain) != 3 or len(timed) != 3:
        raise ValueError("three complete pairs required")

    def throughput(group):
        return median(row["completed"] / row["duration"] for row in group)

    def latency(group):
        values = [row["measured"]["scheduled"] for row in group]
        return median(t["max"] if t["p95"] is None else t["p95"] for t in values)

    return any(abs(metric(timed) - metric(plain)) * 100 > metric(plain) * 5 + 1e-9
               for metric in (throughput,latency))


DIAGNOSTIC_MODES = ("plain", "timed", "timed", "plain", "plain", "timed")
HOTSPOTS = {"Sipper.Endpoint.purge_invite_acks/2", "Sipper.Endpoint.retain_ack_routes/3",
            "Sipper.Endpoint.retire_dialogs/3", "Sipper.Account.retire_monitored_call/4"}


def valid_probe(probe):
    def counter(value):
        return type(value) is int and value >= 0
    try:
        counts = probe["hotspots"]
        boxes = probe["mailboxes"]
        return (counter(probe["scans"]) and 180 <= probe["scans"] <= 300
                and len(counts) == len(HOTSPOTS) and {x["function"] for x in counts} == HOTSPOTS
                and all(counter(x["calls"]) and counter(x["microseconds"]) for x in counts)
                and any(x["calls"] for x in counts)
                and isinstance(boxes, list) and len(boxes) <= 5
                and all(isinstance(x["initial"],str) and counter(x["queued"])
                        and 0 < x["queued"] < 4096 for x in boxes))
    except (KeyError,TypeError):
        return False


def diagnostic_inventory(reports, image, rate, next_mode=None):
    """Only compare a complete, qualified series on a dedicated measurement image."""
    ordered = sorted((x for x in reports if x.get("image") == image and x.get("status") != "built"),
                     key=lambda x: x["created_ns"])
    controls = [x for x in ordered if x["config"]["profile"] in ("driver","peer","outbound")
                and x["config"].get("duration") == 180]
    logs = [x for x in ordered if x["config"]["profile"] == "diagnostic"]
    if len(controls) != 2:
        raise ValueError("require one driver and one peer headroom control")
    earlier = [x for x in ordered if x["created_ns"] < controls[0]["created_ns"]]
    qualifications(inventory(earlier,image,[]),image)
    series = controls + logs
    if (any(len({x[k] for x in series}) != len(series) for k in ("cid","run","created_ns"))
            or series != sorted(series,key=lambda x: x["created_ns"])):
        raise ValueError("controls must precede all diagnostics in separate containers")
    pin = None
    for log in series:
        if (log["stop"] or log["errors"] or log.get("cleanup_error") or not log.get("docker")
                or log["docker"]["ExitCode"] or log["docker"]["OOMKilled"]):
            raise ValueError(f"interrupted series at {log['run']}: {log['stop'] or 'inspect manifest'}")
        actual = verify(log)
        if pin is not None and actual != pin:
            raise ValueError("unmatched control or diagnostic pin")
        pin = actual
    for log, profile in zip(controls, ("driver","peer")):
        row = log["output"][-1]
        if (log["config"] != schedule(profile,rate,180)[0] or row["profile"] != profile
                or row["rate"] != rate or row["duration"] != 180 or not healthy(row)):
            raise ValueError("insufficient driver or peer headroom")
    modes = [x["config"]["mode"] for x in logs]
    if next_mode is not None:
        modes.append(next_mode)
    if (tuple(modes) != DIAGNOSTIC_MODES[:len(modes)] or
            (next_mode is None and len(modes) != len(DIAGNOSTIC_MODES)) or
            any(x["config"] != diagnostic(x["config"]["mode"],rate)[0] for x in logs)):
        raise ValueError("require complete ordered matched diagnostics")
    return logs


def diagnostic_pairs(logs):
    modes = DIAGNOSTIC_MODES
    if len(logs) != len(modes) or any(len({log[k] for log in logs}) != len(logs)
                                     for k in ("cid", "run", "created_ns")):
        raise ValueError("six independent trials required")
    if logs != sorted(logs, key=lambda x: x["created_ns"]):
        raise ValueError("provide trials in creation order")
    first = logs[0]
    pin = verify(first)
    rate = first["config"]["rate"]
    rows = {"plain": [], "timed": []}
    probes = []
    verdicts = []
    for mode, log in zip(modes, logs):
        if (log["config"] != diagnostic(mode, rate)[0] or log["image"] != first["image"]
                or log["stop"] or log["errors"] or log["docker"]["ExitCode"]
                or log["docker"]["OOMKilled"] or verify(log) != pin):
            raise ValueError("unmatched or interrupted diagnostic")
        output = log["output"]
        if mode == "timed":
            probe = output[-1]
            if not valid_probe(probe):
                raise ValueError("missing probe data")
            probes.append(probe)
            output = output[:-1]
        row = output[-1]
        if row["rate"] != rate or row["profile"] != "outbound" or verdict(row) == "inconclusive":
            raise ValueError("inconclusive workload")
        verdicts.append(verdict(row))
        rows[mode].append(row)
    return dict(image=first["image"], rate=rate, probes=probes, verdicts=verdicts,
                instrumentation_bound=instrumentation_bound(**rows))


def fixture_gate(reports, image):
    latest = {}
    for log in sorted((x for x in reports if x.get("image") == image and x.get("status") != "built"),
                      key=lambda x:x["created_ns"]):
        latest[log["config"]["profile"]] = log
    qualifications(latest.values(),image)
    return latest["rate_stall"]


def verify_fixtures(log, reference):
    try:
        samples = log["samples"]
        results = log["output"][-1]["fixtures"]
        if (log["config"] != {"profile":"fixtures"} or log["errors"] or log["stop"]
                or log["docker"]["ExitCode"] or log["docker"]["OOMKilled"]
                or log.get("cleanup_error") or len(samples) < 5
                or samples[0]["t"] > 8 or log["seconds"] - samples[-1]["t"] > 3
                or any(not 0 < b["t"] - a["t"] < 2 for a,b in zip(samples,samples[1:]))
                or any(log[k] != reference[k] for k in ("image","revision","builder","base","gate","flags","versions","cpu_model","kernel"))
                or set(results) != {"parse","encode","uri","address","transaction","dialog","digest","offer_answer"}
                or any(x["iterations"] != 10000 or x["traced_calls"] != 10000 or
                       min(x["elapsed_ns"],x["reductions"],x["allocated_words"]) <= 0 for x in results.values())):
            raise ValueError("incomplete or unmatched fixture result")
    except (KeyError,TypeError,IndexError) as exc:
        raise ValueError("missing fixture evidence") from exc
