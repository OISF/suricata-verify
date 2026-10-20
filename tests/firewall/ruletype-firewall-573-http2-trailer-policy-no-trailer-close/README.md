HTTP/2 trailer state as a phase: policy applies, rules wait

A request that closes with DATA never completes a trailer section, but the
trailer states sit between data and closed in the protocol state graph, and
the state model treats them as phases: a transaction passes a phase whether or
not it has the data for it, the same way a bodyless request passes the data
state. So the `request-trailers`/`response-trailers` drop policies from
`suricata.yaml` decide this flow (drop at the packet that moves the direction
past the state), matching how `ruletype-firewall-575` decides a stream that
does send a trailer block.

The other half of the ruling - mixed header+trailer rules must stay silent
until their trailer data exists - is guarded in IDS mode by
`tests/http2-trailer-mixed-buffer-guard`, so a firewall drop on the same
packet cannot mask it.
