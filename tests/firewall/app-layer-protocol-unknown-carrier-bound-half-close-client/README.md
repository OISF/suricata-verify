Ticket #9424, client half-close: an ``accept:hook`` carrier rule matching
``app-layer-protocol:unknown`` must stop accepting once protocol detection
gives up on a flow whose client half-closed without sending data.

The client sends a bare FIN after the handshake and the server ACKs it, so the
toserver direction carries no payload. The ACK moves ``next_seq`` past the
FIN, which must not be read as one byte carried: otherwise the toserver
direction never looks empty and the one-sided bail never fires while the server
pushes an undecided download.

Expected result: accepted up to the bound, then blocked.
