import json

j = json.loads(open("memory-analysis.json").read())
c = j["components"]

# A rule reload builds a new detection context for every flow worker before
# it frees the old ones. In autofp mode the W threads are the flow workers;
# the RX thread has no detection context.
workers = j["threads"]["packet_by_name"]["W"]
if c["detection_engine_copies"] != 2:
    print("detection engine counted %d times" % c["detection_engine_copies"])
elif c["detection_thread_context"] == 0 and j["measured_with"] == "heap":
    # RSS, used when the allocator has no statistics, may not grow for a
    # context this small
    print("detection thread context not measured")
elif c["detection_thread_context_count"] != workers:
    print("%d detection thread contexts for %d W threads" % (
        c["detection_thread_context_count"], workers))
else:
    total = (c["process_before_setup"] + c["setup_outside_memcaps"] +
             c["detection_engine"] * c["detection_engine_copies"] +
             c["detection_thread_context"] * c["detection_thread_context_count"] +
             c["threads"] + c["capture_buffers"] + c["memcaps"] + c["headroom"])
    if total != j["estimate"]:
        print("estimate %d, components add up to %d" % (j["estimate"], total))
    else:
        print("ok")
