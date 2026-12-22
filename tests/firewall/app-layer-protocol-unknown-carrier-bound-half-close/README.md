Ticket #9424, half-close: an ``accept:hook`` carrier rule matching
``app-layer-protocol:unknown`` must stop accepting once protocol detection
gives up on a flow whose server half-closed without sending data.

A bare FIN takes a sequence number but carries no data. If it is counted as
carried, the toclient direction never reads as empty and the one-sided bail
never fires, so the carrier keeps accepting the client's undecided upload.

Expected result: accepted up to the bound, then blocked.
