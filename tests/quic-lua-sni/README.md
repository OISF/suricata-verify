# QUIC server name from lua

`quic.sni` matches the server name of a QUIC connection from a rule (sid 1),
and `suricata.quic` reads the same value from a lua script (sid 2).

`suricata.tls` cannot be used for this: its `get_tx()` requires `ALPROTO_TLS`,
so it returns nil for a QUIC flow.
