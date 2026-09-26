# file_data on HTTP/2, 8.0.x backport behavior

Pins the filedata behavior on HTTP/2 for the 8.0.x backport of
"detect/file-data: report a final no match at engine eof" (ticket 9127).

The 8.0.x http2 tx state ignores direction: a server DATA frame or an early
response END_STREAM moves it past HTTP2StateDataClient while the request
body is still streaming. The backport therefore excludes HTTP/2 from the
no-match-at-eof definiteness check, keeping http2 exactly as before the
change: the engine never goes definitive and keeps matching the request
body as it arrives.

8.0.x cannot express this as a firewall rule: it has no named http2
progress states, and the filedata engine (hooked at the request data
state) is rejected against any parseable http2 hook. A plain rule is used
instead. The test checks that a %PDF in the final body part still alerts
after the request has been fully streamed, and that request and response
bodies are tracked as files.

Note: on 8.0.x, body data that arrives after the response has started is
not inspected by the filedata engine (pre-existing limitation, the tx state
is shared across directions); main fixes this with per-direction tx
progress, which test 153 covers.

Gated to the 8.0.x line only (min-version 8.0.8, lt-version 9): on main
the same pcap is handled by test 153 instead.
