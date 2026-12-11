import json

with open("eve.json") as f:
    stats = [json.loads(line) for line in f
             if json.loads(line)["event_type"] == "stats"]
memory = stats[-1]["stats"]["resources"]["memory"]
memcaps = memory["memcaps"]

for name in ("http", "http_byterange", "ftp"):
    assert name not in memcaps, name
assert "flow" in memcaps
per_memcap = sum(v["total"] for k, v in memcaps.items()
                 if isinstance(v, dict))
assert memcaps["total"] == per_memcap, (memcaps["total"], per_memcap)
print("ok")
