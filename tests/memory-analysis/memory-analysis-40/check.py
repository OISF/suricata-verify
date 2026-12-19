# With resources.enabled: no, no stats event carries a resources section.
import json
import sys

stats = []
with open("eve.json") as f:
    for line in f:
        ev = json.loads(line)
        if ev.get("event_type") == "stats":
            stats.append(ev["stats"])
if not stats:
    sys.exit("no stats event")
bad = [s["resources"] for s in stats if "resources" in s]
print("ok" if not bad else "bad: resources %s" % bad[0])
