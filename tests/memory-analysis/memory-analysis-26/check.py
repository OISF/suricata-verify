import json

j = json.loads(open("memory-analysis.json").read())
got = (j["threads_measured"], j["threads"]["packet"],
       j["threads"]["packet_by_name"], j["workers"])
if got == (True, 4, {"RX": 1, "W": 3}, 4):
    print("ok")
else:
    print("threads: %s" % (got,))
