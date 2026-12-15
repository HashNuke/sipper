"""Export aggregate trial evidence without private diagnostics or local paths."""


def compact(log):
    fields = ("run", "image", "config", "peak", "kernel", "cpu_model", "versions", "flags",
              "revision", "base", "builder", "gate", "seconds", "sampling", "release", "headroom")
    report = {k: log[k] for k in fields if k in log}
    docker = log.get("docker", {})
    report.update(exit=docker.get("ExitCode"), oom=docker.get("OOMKilled"),
                  diagnostics=len(log["errors"]), stopped=bool(log["stop"]))
    report["output"] = [row for row in log["output"] if isinstance(row, dict)
                        and not {"progress", "completed_so_far"}.intersection(row)]
    samples = log["samples"]
    if samples:
        report["window"] = summarize(samples)
        if len(samples) >= 680:
            report["initial"] = summarize(samples[:320])
            report["tail"] = summarize(samples[320:])
    return report


def summarize(samples):
    first, last = samples[0], samples[-1]
    return dict(n=len(samples), first=first["t"], last=last["t"],
                max_gap=round(max((b["t"]-a["t"] for a,b in zip(samples,samples[1:])),default=0),3),
                max_pressure=max(s["pressure"] for s in samples),
                peak_tasks=max(s["tasks"] for s in samples),
                min_available=min(s["available"] for s in samples),
                events=last["events"], final_mem=last["mem"],
                max_mem={k:max(s["mem"][k] for s in samples) for k in last["mem"]},
                cpu_delta={k:v-first["cpu"][k] for k,v in last["cpu"].items()})
