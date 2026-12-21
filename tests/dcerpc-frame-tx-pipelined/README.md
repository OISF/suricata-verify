# DCERPC frames as transaction children: pipelined calls, answered out of order

Companion to `tests/dcerpc-frame-tx`, which runs on a sequential exchange. This
one is the case where the two ways of naming a transaction stop agreeing.

`gen_pcap.py` rebuilds a DCERPC/TCP flow from the PDUs of
`tests/dcerpc/dcerpc-dce-iface-02` (bind, bind-ack, one request, one response),
changing only the call id and the last four stub bytes, which become a per-call
marker so a rule can name the call:

- bind and bind-ack: tx 0.
- call 30: request and response, so its transaction completes while two others
  are open, and DCERPC frees txs from the middle of the parser's list.
- calls 31 and 32: pipelined requests, answered in the other order.

What is pinned is which transaction each frame lands on. The parser cuts a
PDU's frames before it knows their owner - the call id that resolves it is in
the header the frames were made from - and attaches them once an arm has found
or created the tx. The id a frame carries has to be the one
`AppLayerParserGetTx` resolves for this protocol, which is `tx.id - 1`; the
position in the tx list would be in range but wrong, and only diverges once a
tx has been freed, which is what this capture arranges.

Requires 9.0 or newer: the tx-child model of frame delivery.

Rules: one `frame:dcerpc.pdu` rule per call half, six of them, plus one for the
bind. Each alert is asserted with the tx it ran in, the tx the frame belongs
to, and the frame's offset and length.

Checks:

1. The bind is tx 0 at offset 0.
2. Call 30's request and response are both tx 1: the completed call keeps its
   own frames after its tx leaves the list.
3. Calls 31 and 32 are tx 2 and tx 3 for their requests, and the responses name
   the same two ids - in the reverse order of arrival. The to-client offsets
   (84, 168, 252) run in packet order while the tx ids do not, which is the
   shape a position-based lookup cannot produce.
4. Four `dcerpc` tx events, one per call: the pipelining is what the capture
   carries. The applayer event for a call carries no `tx_id`, so it cannot
   corroborate the attribution; that gap is not new here.

Mutation control: attaching by list position instead of `tx.id - 1` fails 5 of
these checks, and only 1 of the sequential test's - that case is worth
knowing, since a sequential capture looks greener than it tests. Stashing the
engine change altogether makes every attribution assertion fail.
