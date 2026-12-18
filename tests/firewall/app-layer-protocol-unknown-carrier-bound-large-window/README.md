Ticket #9424, the regime the report is about: receive window at or above
stream.reassembly.depth.

The client pushes 300 x 1460 bytes of data no probing parser identifies on a
flow the policy carries with an app-layer-protocol:unknown accept:hook. With
depth 128kb below the advertised window, the data reassembly can keep never
crosses the bail-out limit, so on an unfixed engine the flow is accepted to
the end of the capture. With the bound applied the flow is failed and the
rest hits default drop.
