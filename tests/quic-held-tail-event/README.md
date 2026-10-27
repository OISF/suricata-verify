# quic-held-tail-event

A new connection reuses a completed connection's IDs and sends its ClientHello
tail first in more disjoint fragments than the per-direction range limit. Bytes
that cannot be held any more must raise `quic.crypto_frag_too_long` instead of
being dropped silently: the flow logs the first SNI and the event.

The synthetic capture contains valid encrypted Initial packets on one UDP
five-tuple (port 4434) and exercises passive Initial parsing, not a complete
TLS session.
