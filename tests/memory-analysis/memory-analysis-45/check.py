import json

with open("memory-analysis.json") as f:
    report = json.load(f)

names = [m["name"] for m in report["memcaps"]]
for name in ("app-layer.protocols.http.memcap",
             "app-layer.protocols.http.byterange.memcap",
             "app-layer.protocols.ftp.memcap"):
    assert name not in names, name
assert "flow.memcap" in names
assert sum(m["memcap"] for m in report["memcaps"]) == \
    report["components"]["memcaps"]
print("ok")
