import json
import sys

# With Landlock on, the /proc and /sys files are opened before the sandbox
# is applied, so the counters read from them stay nonzero.
stats = [json.loads(line) for line in open("eve.json")]
stats = [e["stats"] for e in stats if e.get("event_type") == "stats"]
if not stats:
    sys.exit("no stats event")
mem = stats[-1]["resources"]["memory"]
values = {
    "rss.current": mem.get("rss", {}).get("current"),
    "cgroup.current": mem.get("cgroup", {}).get("current"),
    "cgroup.peak": mem.get("cgroup", {}).get("peak"),
}
zero = [k for k, v in values.items() if v is not None and v <= 0]
if values["rss.current"] is None:
    zero.append("rss.current missing")
print("ok" if not zero else "zero: %s" % ", ".join(zero))
