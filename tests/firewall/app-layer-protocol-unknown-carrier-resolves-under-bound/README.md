Guard for ticket #9424: protocol detection must still conclude for flows that
stay below the bound on undecided data.

The client pushes data no probing parser identifies, then the server sends an
HTTP response, which resolves the flow. The volume is under the bound, so the
bail-out must not fire.

Expected result: the flow is classified as http and all packets are accepted
by the carrier rule.
