With the HTTP parser disabled, its memcap isn't used, so an unset
app-layer.protocols.http.memcap doesn't stop -T with a memory limit.
