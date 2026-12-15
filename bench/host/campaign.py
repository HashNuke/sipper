"""Conservative classification for the bounded one-core campaign."""
from guard import binary_point


def verdict(row):
    """Call only after confirming independent driver and peer controls."""
    if row["duration"] != 180 or row["profile"] != "outbound" or not row["retired"]:
        return "inconclusive"
    planned = 180 * row["rate"]
    lost = row["missed"] + row["rejected"] + sum(row["failures"].values())
    peer = row["peer"]
    if (row["scheduled"] != planned or row["completed"] + lost != planned or
            peer["first_invites"] != row["completed"] or peer["success"] != row["completed"] or peer["failed"]):
        return "inconclusive"
    first, last = (row["windows"][k]["visible"] for k in ("first", "last"))
    if first["n"] != 30 or last["n"] != 30:
        return "inconclusive"
    if lost or any(row["udp"].values()) or peer["retransmissions"]:
        return "fail"
    timing = row["measured"]["scheduled"]
    if timing["count"] != 120 * row["rate"]:
        return "inconclusive"
    if last["sum"] - first["sum"] > 30 or timing["over500"] * 100 > timing["count"]:
        return "fail"
    return "pass"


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
    if profile not in ("outbound", "peer", "driver", "idle") or not 1 <= rate <= 100:
        raise ValueError("unsupported campaign profile")
    if duration not in (10, 180, 1800):
        raise ValueError("unsupported measurement window")
    budget = 2100 if duration == 1800 else 300
    # Setup, hold, UDP BYE timeout, retirement, close, and 5s margin.
    drain = 5 + 2 + 32 + 38 + 5 + 5
    if 15 + duration + drain + 15 > budget:
        raise ValueError("schedule cannot fit")
    return dict(profile=profile, rate=rate, duration=duration), budget


def healthy(row):
    if row["profile"] not in ("driver", "peer"):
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
    return peer["first_invites"] == peer["success"] == n and peer["failed"] == peer["retransmissions"] == 0


def validated_history(logs, image):
    """Replay the chosen reports in order. Never merge across images."""
    history = {}
    seen = set()
    controls = set()
    for log in logs:
        if (log["run"] in seen or log["image"] != image or log["stop"] or log["errors"] or
                log["docker"]["ExitCode"] or log["docker"]["OOMKilled"]):
            raise ValueError("duplicate, failed or mismatched trial")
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
