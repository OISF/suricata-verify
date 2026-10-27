# quic-held-tail-event

A new connection reuses a completed connection's IDs and sends its ClientHello
tail first in more disjoint fragments than the per-direction range limit. The
current engine does not carry those tail fragments into the new handshake. The
reusing Initial raises `quic.error_on_data` when it conflicts with the recorded
ClientHello; packets that still exceed the reassembly range cap raise
`quic.crypto_frag_too_long`.

The synthetic capture contains valid encrypted Initial packets on one UDP
five-tuple (port 4434) and exercises passive Initial parsing, not a complete
TLS session. Its assertions cover the reuse conflict and the subsequent
range-cap events; they do not claim that the removed held-tail carry still
occurs.
