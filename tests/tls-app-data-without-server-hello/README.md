# Description

A record of type 23 (application_data) is what the TLS parser uses as proof
that a handshake finished, and that proof turns payload inspection off for
the whole flow. This capture covers both directions with no ServerHello
anywhere: in one flow the client sends its ClientHello and an
application_data record in one segment; in the other the server - which
never handshakes - sends its own type 23 record. A client record is not
evidence about the server's side, so the client's payloads have to stay under
inspection. The server's record speaks for the server and still ends the
handshake, as on a mid-stream pickup.

# Rules

- `sid:1` / `sid:2`: the markers in the client's application_data records
  (the one glued to the ClientHello, and a later one). Both must alert; on
  the un-fixed engine neither does, because the first type 23 record ends
  the handshake and the rest of the flow is dropped from inspection.
- `sid:3`: the marker in the **server's** type 23 record. Must stay 0: the
  server's own record ends the handshake, so a guard that also refuses the
  server's records (and with them every mid-stream pickup) is red here.
- `sid:4` / `sid:5`: the premise pair, through the `tls.version` keyword,
  which reads the hello of the direction the rule inspects
  (src/detect-tls-version.c:135-146). `sid:4` (to_server) must alert once
  per flow - the client asserted TLS 1.2; `sid:5` (to_client) must stay 0 -
  a match there would require the server's own hello to have decoded, so the
  zero is the absence of a ServerHello, not the absence of an event. Add a
  ServerHello to this capture and the fixture stops being the bypass it
  claims to be. The keyword form is used because a cert-less handshake below
  TLS 1.3 emits no `tls` event at all (src/output-json-tls.c:542), and this
  engine has no `tls.handshake.type` field to ask.

The `flow` check pins that both flows are tracked as TLS, so a passing
result cannot come from flows the engine never decoded.

`encryption-handling` is pinned to `track-only` (the default) so the test
covers the payload-inspection decision itself rather than the bypass mode.

# PCAP

`input.pcap` is crafted by `craft-pcap.py` (see that file), which copies the
record builders of `../tls-app-data-after-server-hello/craft-pcap.py` (code
copy, unenforced drift) and
computes TCP checksums over the pseudo-header; the engine's own
`tcp.invalid_checksum` counter reads 0 on this capture, so the result does
not depend on the checksum-validation mode. The client flights of the two
captures are *not* identical (the control's client also sends a CCS
record), so the pairing argument is the shared record types and markers, not
byte-identical clients.
