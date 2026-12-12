Ticket #9424, toclient direction: an ``accept:hook`` carrier rule matching
``app-layer-protocol:unknown`` must stop accepting once protocol detection
gives up on the flow.

Here the server pushes the unidentifiable data and the client never answers,
so the bound must be enforced on the toclient byte count as well.

Expected result: accepted up to the bound, then blocked.
