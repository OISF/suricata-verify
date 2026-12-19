Without a memory limit, -T has nothing to check: it logs no estimate
and doesn't warn about a memcap that has no limit, here the unset
app-layer.protocols.http.memcap.
