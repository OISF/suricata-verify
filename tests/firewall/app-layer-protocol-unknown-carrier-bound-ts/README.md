Ticket #9424: a firewall ``accept:hook`` carrier rule matching
``app-layer-protocol:unknown`` must stop accepting once protocol detection
gives up on the flow.

The client pushes data no probing parser can identify and the server never
sends application data, so detection can not conclude. It must bail out once
the flow has carried more than the bound, after which the default packet
policy applies.

Expected result: accepted up to the bound, then blocked.
