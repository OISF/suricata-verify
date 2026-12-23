# Description

The fatal-alert half of the handshake-evidence change, companion to
`../tls-app-data-without-server-hello` (the evasion) and
`../tls-app-data-after-server-hello` (the control).

The engine takes an `application_data` record as handshake proof only once the
**server's own track** shows a ServerHello. The alert parser used to ignore the
direction its record arrived in and set both tracks to FINISHED on a fatal
alert, and `TLS_STATE_SERVER_FINISHED(4) >= TLS_STATE_SERVER_HELLO(1)`: so a
client could advance the track the guard reads from its own stream, and the
next application record from it switched payload inspection off for the whole
flow. That is the bypass this capture pins - one extra record, no server packet,
nothing lost.

One flow to 172.16.0.10:443: ClientHello, a fatal alert **from the client**
(type 21, level 2, description 10), then two cleartext application_data
records. There is no ServerHello anywhere, so no peer holds key material and
both markers must be inspected and alert. The alert closes the client's side of
the handshake and nothing else.

What the siblings pin is the guard itself; what this one adds is that a client
record cannot supply server-side evidence. On a tree carrying the guard but not
the direction fix the two markers go silent, so the suite discriminates the
alert half and not only the application-data half.

`encryption-handling` is pinned to `track-only` so the test covers the
payload-inspection decision itself rather than the bypass mode. The premise pair
(`sid:3`/`sid:4`, through the `tls.version` keyword) is the siblings'.

# PCAP

`input.pcap` is crafted by `craft-pcap.py` (see that file), whose record
builders are a copy of the ones in
`../tls-app-data-without-server-hello/craft-pcap.py` (code copy, unenforced
drift); what differs is the record sequence around them. `tshark` dissects the
capture as TLS: one alert record with level 2 and two type 23 records.
