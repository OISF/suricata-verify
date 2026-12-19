# A decoy ClientHello cannot hide behind retransmission dedup

A ClientHello with `message_seq` 0 and SNI `good.example`, a
HelloVerifyRequest, then a second ClientHello repeating `message_seq`
0 with the same length and type but different bytes: other SNI
(`evil.example`), other cookie. RFC 6347 4.2.5 makes a retransmission
the *same bytes*; anything else is not one. The queue remembers the
delivered body's digest: an identical retransmission stays silent, a
conflicting one is logged, is matchable by `dtls.sni` and raises
`conflicting_retransmission`, so the decoy cannot hide the traffic it
mimics. The control with the RFC shape (message_seq 1) is
`dtls-decoy-ch-rfc`.

Before this fix, the identity was `(message_seq, length, type)` only
and the second hello was dropped as a retransmission: `evil.example`
was never logged and never alerted, with no anomaly.

Capture: `python3 ../dtls-basics/gen_pcap.py decoy-ch input.pcap`.
