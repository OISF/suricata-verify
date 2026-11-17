# Description

The false-positive half of the handshake-evidence change. The fix makes the
TLS parser ask for handshake evidence before it believes an application_data
record, and a guard that asks for more evidence than a ServerHello - or that
reads the track of the wrong stream - would start treating genuine TLS
traffic as plaintext. That is worse than the evasion it closes: it turns a
blind spot into a false-positive generator, so this test must stay green
before the evasion test is worth anything.

Two flows, one per protocol version:

- port 4444: TLS 1.2. ClientHello, ServerHello, ChangeCipherSpec, an
  encrypted server record, then the client's own encrypted records.
- port 4445: TLS 1.3, where the server flight after the ServerHello is
  itself a type 23 record. That small flight is the case a
  "wait for the certificate" style guard breaks.

The encrypted application_data records carry plaintext-looking markers.
They must never be looked at.

# Rules

`sid:1` to `sid:4` match on the client-side markers, `sid:5` on the
server-side one. None may alert. The `flow` check pins both flows as TLS and
the `tls` check pins the 1.3 negotiation, so the absence of alerts cannot be
an artefact of the capture never being parsed.

There is no `tls` event for the TLS 1.2 flow by design and independently of
the fix: without a certificate in the handshake the JSON logger skips the
record unless the negotiated version is above TLS 1.2
(`SSL_AL_FLAG_LOG_WITHOUT_CERT`, src/output-json-tls.c:542, set at
src/app-layer-ssl.c:760). That is why the 1.2 leg is asserted through the
`flow` event.

`encryption-handling` is pinned to `track-only` (the default) so the test
covers the payload-inspection decision itself rather than the bypass mode.

# The must-alert and why it is to_server

`sid:6` matches the client's own TLS record header (`16 03 03`) and must
alert once per flow - the lower bound that makes the zero counts above a
statement about inspection rather than about a track the engine never read.

The direction is pinned because it was measured, not assumed: in a
TLS-tracked run no **to_client** handshake byte reaches the content matcher
at all - the ServerHello's session-id filler is unmatchable there and a
to_client-only `16 03 03` probe returns 0 (the crafted ServerHello record
header carries 0x0303, so the pattern is present in the to_client bytes; what
is absent is the delivery) - while the client's own record headers do. A
positive premise taken from the to_client track would therefore be a rule that
can never fire, which is how a control silently stops being a control.

# PCAP

`input.pcap` is crafted by `craft-pcap.py` (see that file), which computes
TCP checksums over the pseudo-header; the engine's own
`tcp.invalid_checksum` counter reads 0 on this capture, so the result does
not depend on the checksum-validation mode. A deliberately
corrupted-checksum leg (exercising the checksum-discard over-correction
class) is deferred: its expected outcome depends on the engine-side decision
the companion MR is held for, and with valid checksums these fixtures no
longer depend on the checksum-validation mode.
