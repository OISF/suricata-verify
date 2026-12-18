SIP over TCP with two requests pipelined into one segment.

The sub-frames of a PDU (request line, headers, body) are located by an
offset into the stream slice the PDU came in. When a segment carries more
than one PDU, a helper building them from the start of the slice gives
every PDU after the first the offsets of the first one, so a `frame:` rule
for the second request never matches and the first request matches twice.

The test pins the correct attribution: each rule alerts once, the second
tx's frames cover the second request's own bytes, and the frame alerts
carry the 0-based tx id of the transaction they belong to.
