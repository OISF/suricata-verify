# DCERPC frames as transaction children

One TCP stream with two DCERPC calls: a bind PDU and its answer, then a request
and its answer. Each PDU is cut into hdr/pdu/data frames by a parser that does
not yet know which transaction owns them - the call id that resolves the tx is
in the header the frames were made from - so the frames move to the tx once the
PDU dispatch has found or created it.

Requires 9.0 or newer: the tx-child model of frame delivery.

The point is attribution, not detection: every match is asserted with the tx the
alert itself ran in, so the checks fail if frames are credited to the wrong
transaction as well as if they go missing.

DCERPC emits no standalone `frame` events, neither before nor after the change,
so the attribution is pinned through the `frame` object each alert carries.

Rules:

- sid 10 is a pure frame rule over `dcerpc.pdu`. A match is worth nothing unless
  it names the transaction it ran in, so each packet is asserted with its own
  tx and frame direction.
- sid 11 is the generic stream frame, which stays in the flow container: frames
  of the connection, not of a call. `frame.tx_id: null`.

Checks:

1. One alert per PDU packet, with the tx it ran in and the frame that produced
   it: tx 0 for the bind and its answer, tx 1 for the request and its answer.
   The stream offsets show the ordering - the tx 1 request starts where tx 0's
   PDU ends - so a frame credited to the wrong tx is a wrong offset, not only a
   wrong tx_id.
2. The same rule matched exactly 4 times: no duplicate from a tx-less pass over
   the flow container, none missing.
3. The stream frames of both directions stay flow-level, `frame.tx_id: null`, in
   the same run: a tx-owned frame always carries tx_id, so only these can report
   it null.
