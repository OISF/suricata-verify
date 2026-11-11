# file.data; absent; on HTTP/2 (http2-range capture) - per-direction pin

The range-capture sibling of test 555: same per-direction pin of
`file.data; absent;` on HTTP/2 on 8.0.x over the http2-range capture
(test.yaml points at tests/http2-range/http2-range.pcap directly) - 18
request and 15 response absent alerts plus 3 control, passing on the
pre-change base and the fixed head alike. Like every absent-based test
here (554-557) it cannot see the backport's exclusion: `file.data;
absent;` returns through `eof && match_on_null`, which never consults
the definitive flag.

Gated 8.0.x only (min-version 8.0.8, lt-version 9) like 554/555: on
main the per-direction tx progress makes the exclusion unnecessary.