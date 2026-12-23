# DoH2 logging with `requests: yes` and `responses: no`

A DoH2 stream is logged once, when it is closed. Its response has then been
decoded too, but with responses turned off the record has to hold the query.

## Pcap

From the `dns-over-http2` test.
