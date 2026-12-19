import json

j = json.loads(open("memory-analysis.json").read())
c = j["components"]

# the estimate is the sum of its components
total = (c["process_before_setup"] + c["setup_outside_memcaps"] +
         c["detection_engine"] * c["detection_engine_copies"] +
         c["detection_thread_context"] * c["detection_thread_context_count"] +
         c["threads"] + c["capture_buffers"] + c["memcaps"] + c["headroom"])
if total != j["estimate"]:
    print("estimate %d, components add up to %d" % (j["estimate"], total))
    raise SystemExit(0)

# The worker preallocates its stream sessions during thread setup. That
# memory is under stream.memcap, which the estimate counts in full, so it
# must not also be counted in the threads component.
stream = next(m for m in j["memcaps"] if m["name"] == "stream.memcap")
if c["threads"] >= stream["memuse"]:
    print("threads %d includes the %d preallocated under stream.memcap" % (
        c["threads"], stream["memuse"]))
else:
    print("ok")
