# file.data; absent; on HTTP/2 (http2-keywords capture) - per-direction pin

Pins `file.data; absent;` firing per direction on HTTP/2 on 8.0.x: over
the http2-keywords capture (test.yaml points at tests/http2-keywords/
input.pcap directly - a live capture, not synthetic), the to_server and
to_client absent rules plus a control content rule proving the flow is
inspected give 21 request and 15 response absent alerts and 6 control
alerts, passing on the pre-change base and the fixed head alike.

These counts neither see nor can see the backport's http2 exclusion:
`file.data; absent;` returns through `eof && match_on_null`, which
never consults the definitive flag, so no absent rule changes when the
exclusion is removed (verified with the guard taken out - 554, 555, 556
and 557 all pass without it). A file.data content rule does see the
exclusion; this test's value is pinning the observable per-direction
absent behaviour against future change.

Gated 8.0.x only (min-version 8.0.8, lt-version 9) like 554: on main
the per-direction tx progress makes the exclusion unnecessary.