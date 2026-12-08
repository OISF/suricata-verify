# file.data; absent; on DoH2 (dns-over-http2 capture) - per-direction pin

The doh2 companion of test 555. The 8.0.x backport of "detect/file-data:
report a final no match at engine eof" excludes http2 and doh2 from the
no-match-at-eof definiteness check (the http2 engine registrations are
mirrored to doh2 and the doh2 tx state shares the direction-blind
design). This test pins the observable doh2 behaviour: over the
dns.google capture (tests/dns-over-http2, reused byte for byte),
`file.data; absent;` fires per direction - 13 request and 9 response
absent alerts plus 4 control alerts proving the flow is inspected.

Like 554-556 this test cannot see the exclusion (`file.data; absent;`
returns through `eof && match_on_null`, which never consults the
definitive flag; identical counts measured with and without it over
four real doh2 captures and three synthetic mid-stream inversions), so
it pins the behaviour against future change instead.

Gated 8.0.x only (min-version 8.0.8, lt-version 9) like 554/555: on
main the per-direction tx progress makes the exclusion unnecessary.