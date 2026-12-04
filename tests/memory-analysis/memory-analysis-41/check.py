# By default the stats event reports resources.memory and resources.cpu,
# but not the heap counters, which need resources.memory.heap: yes.
import json
import sys

last = None
with open("eve.json") as f:
    for line in f:
        ev = json.loads(line)
        if ev.get("event_type") == "stats":
            last = ev["stats"]
if last is None:
    sys.exit("no stats event")
res = last.get("resources", {})
problems = []
if "memory" not in res:
    problems.append("no resources.memory")
if "cpu" not in res:
    problems.append("no resources.cpu")
if "heap" in res.get("memory", {}):
    problems.append("resources.memory.heap reported by default")
print("ok" if not problems else "bad: " + "; ".join(problems))
