Companion to ticket #9424: a server-only TLS flow whose handshake never
completes, carried by a protocol rule in `final` mode.

The record header latches tls on the to client direction, then detection gives
up on the flow. `DisableAppLayer()` sets the flow wide value to `failed` but
only turns a direction to `failed` if that direction was still unknown
(`src/app-layer.c:260-276`), so the to client direction keeps reading `tls`. A
protocol rule in the default `direction` mode matches on that value and carries
the rest of the flow with no app layer behind it: 124 of 154 packets here. The
same rule written with `,final` reads the flow wide value and stops, leaving
3 packets accepted and the rest to the default packet policy, which is what this
test pins.

`final` closes the case where detection gave up while a direction kept its
protocol. It does not close a flow whose latched protocol never completes, such
as a client side TLS record with an oversized length claim: there the flow stays
`tls`, so `tls,final` keeps matching, 165 of 165 packets on
`app-layer-protocol-unknown-carrier-bound-latched-tls`'s capture with this same
rule set. A `flow.bytes` limit on that rule bounds only what is carried before
a decision is reached, 160 of 165 at 8 KiB, because an accepted flow is not put
back through the hook. What holds that case today is `stream.reassembly.depth`.

The `app-layer-protocol:unknown` rules carry the setup, so a flow is not
accepted merely for being undecided.
