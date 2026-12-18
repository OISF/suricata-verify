RFB frames, with their transaction
==================================

One RFB 3.7 connection with security type `None`, borrowed from `rfb-parser`:
the server and client protocol versions, the server's security type list, the
client's one-byte selection, the client init and the server init.

RFB has a single transaction per connection (`new_tx()` is called once) and its
only frame type is `pdu`, one frame per handshake message - eleven of them,
counting the FailureReason message that `rfb-failure-reason-frame` covers. Ten
of the eleven are cut with the transaction in hand; the exception is the
server's protocol version, the first frame of the connection, which is now cut
after the transaction is created instead of before.

Four things the pins hold:

* **Ownership.** All six pdu frames carry `frame.tx_id: 0`. Against a build
  without the migration they have no transaction, and the mixed rule below
  gives no alert: its frame part looks for a frame the transaction owns.
* **The length of a frame is the length of its message.** The client's
  selection and its client init are one byte each, at offsets 12 and 13, and
  arrive in two one-byte segments that reach the parser in one call. The frame
  at offset 13 is `len 1` here; it used to be `len 2`, because the parser
  passed the running total of consumed bytes as the length. The selection
  frame, the first message of the call, was right either way; the client init
  frame ran past its own message and, with only 14 client bytes in this
  capture, never completed - `endswith` does not match at the message end.
  The overrun reaches the next message's bytes only when the client sends more.
* **A mixed rule needs the transactional form.** `rfb.sectype` is a toserver
  keyword and `rfb.name` a toclient one, so a rule with both and a frame part
  has to use `=>`. It matches: the keywords and the ServerInit frame are all
  the same transaction's. A rule with only `rfb.sectype` (or `rfb.secresult`)
  and a frame part is rejected at load time - neither registers a content
  buffer, so the frame content would become the frame-buffer fast pattern, and
  that rule shape never matches.
* **Frame data lifetime.** The frame part of a mixed rule only matches frames
  whose bytes are still in the stream reassembly window. `rfb.name` is parsed
  from the ServerInit message, the last one, so the only frame it can be paired
  with is ServerInit's own: sid 11 pairs it with the protocol version frame,
  which matches nothing because those bytes were consumed long before the name
  was known. The same limit shows up with any migrated protocol whose keyword
  is filled later than its frames (an SMTP `smtp.mail_from` rule cannot match
  the earlier `EHLO` command line either), and it is not specific to the
  ownership model.

The pdu frames for the last three messages log at teardown (`pcap_cnt` is
absent), so the pins use direction, offset and length rather than the packet
count; the first three log on their own packet.
