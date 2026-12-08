# file.data content rule that sees the no-match-at-eof guard (http2-errorcode capture)

The discriminating companion of 554-557. Unlike `file.data; absent;`,
whose result never consults the definitive flag, a non-fast-pattern
`file.data` content rule sharing a buffer set with `http2.header_name`
does depend on it. Over the two gRPC POST flows of the
http2-errorcode capture the rule fires once per flow (2 alerts) with
the 8.0.x backport's http2/doh2 guard in place, and only the first
flow alerts (1) with the guard removed - measured on a build with
`definitive = eof`, matching the review's probe counts (pcap_cnt 30
and 33 vs 30 alone). A regression in the guard therefore fails this
test instead of silently dropping HTTP/2 request-body alerts.

This test passes on the pre-backport base and on the fixed head
alike - measured on both. It fails only when the http2/doh2 exclusion
is removed, so it pins the guard against regression rather than the
backport.

Gated 8.0.x only (min-version 8.0.8, lt-version 9) like 554-557: on
main the per-direction tx progress makes the guard unnecessary and the
rule fires once there.