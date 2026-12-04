import json
import os

# Without a threads setting, the autofp worker count is the online CPU count
# times detect-thread-ratio (1), whatever the worker core list holds.
j = json.loads(open("memory-analysis.json").read())
w = j["threads"]["packet_by_name"].get("W")
ncpus = os.sysconf("SC_NPROCESSORS_ONLN")
print("ok" if w == ncpus else "W=%s, online CPUs=%s" % (w, ncpus))
