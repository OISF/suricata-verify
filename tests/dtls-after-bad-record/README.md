DTLS record framing: parsing continues after a bad handshake record.

Each flow sends a ClientHello, then one datagram pairing a broken
handshake record - a truncated handshake header in one flow, a
fragment declaring more bytes than its record holds in the other -
with a second ClientHello. An endpoint discards the invalid record
and keeps the datagram (RFC 6347 4.1.2.7), so the second hello is
parsed, logged and matched, and the broken record raises
dtls.invalid_handshake.
