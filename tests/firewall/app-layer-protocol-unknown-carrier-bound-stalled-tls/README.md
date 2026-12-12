Ticket #9424: carrier rule on ``app-layer-protocol:unknown`` over data framed
like a TLS record whose handshake is never completed.

The first bytes make the probing parser see a candidate, but the record never
gets delivered, so detection neither concludes nor times out. The bound on
undecided data has to stop the flow.

Expected result: accepted up to the bound, then blocked.
