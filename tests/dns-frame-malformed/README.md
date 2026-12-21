dns-frame-malformed
===================

DNS over UDP where one query datagram is malformed (QDCOUNT 5, junk body
carrying the marker `MALFORMEDX`) between valid ones in the same flow.

The parser creates the `dns.pdu` frame over the datagram before decoding
it (frame-first, as for other UDP tx-child parsers), so a datagram that
fails to parse keeps its frame even though no transaction is built:

- a `frame:dns.pdu` rule matches the malformed datagram (sid 1);
- frame logging writes a record for it with `tx_id: null`;
- the valid messages' frames are unchanged (sid 2) and the datagram
  still reaches packet content inspection (sid 3).

Before the frame-first ordering in the tx-child DNS path, the malformed
datagram lost its frame entirely: sid 1 gave no alert and no frame
record existed for it, while main logged both.
