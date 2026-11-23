HTTP/2 frames, with their transactions
======================================

One h2c (HTTP/2 over plain TCP) session, crafted by `gen_pcap.py`: the client
preface and a SETTINGS, the server's SETTINGS and a SETTINGS acknowledge, then
two requests on streams 1 and 3, each answered with HEADERS and a DATA frame that
ends the stream, and finally a WINDOW_UPDATE on stream 0.

HTTP/2 is a frame-first parser: the parser cuts a frame as soon as it has the
9-byte frame header, and it only learns which transaction the frame belongs to
when it has parsed the payload - the stream id for a HEADERS frame, and for
PUSH_PROMISE and CONTINUATION the stream id *inside* the payload. So the frames
are created in the flow container and moved to the transaction afterwards, which
is the deferred-attach path the SIP, LDAP, DCERPC and MQTT migrations use.

Three things the capture is shaped to pin:

* **Which transaction owns which frame.** Every frame is cut three ways (`hdr`,
  `data`, `pdu`), so 30 of the 32 frame events are those triples: 1 each for the
  two SETTINGS transactions (0 and 1), 9 for each request stream (2 and 3), 3 for
  the WINDOW_UPDATE (4) and 3 for the SETTINGS acknowledge.
* **A frame with no transaction.** The parser skips a zero-length SETTINGS before
  it resolves an owner, so the acknowledge's three frames stay in the flow
  container - `frame.tx_id: null`, and its `data` frame has length 0 and is not
  complete. A frame-only rule still alerts on them (sid 1); a rule that also
  asks for a transaction keyword does not (sid 14).
* **Transaction ids, not list positions.** HTTP/2 frees a completed transaction
  from the middle of its list, so the position of a stream's transaction is not
  what the frame API's lookup expects. Stream 3 is the second request and its
  transaction id is 3, and the pins on `frame.tx_id: 3` (and on sid 10, whose
  alert has `tx_id: 3` and `frame.tx_id: 3`) hold the difference: attaching by
  list position instead makes the alerts lose their frame entirely.

Mixed rules work in the direction the transaction is inspected in: a request
keyword with the request's own frames (sid 10, 11) alerts, and so does a
request keyword with a response frame (sid 13): the frame part is direction
independent, and a rule whose targeted frames have not appeared yet is
revisited while the transaction is open, so the late frame completes the
pairing. Neither a frame rule pinned to the other direction (sid 3) nor the
cross-stream pairing (sid 12) and the keyword against frames no transaction
owns (sid 14) match.

Against a build without the migration, sid 10 and 11 give zero alerts (the
transaction owned no frame to match) and the `frame.tx_id` values are one higher:
the parser annotated frames with its own 1-based counter, which was only ever
logged before, and the frame API takes the 0-based one.
