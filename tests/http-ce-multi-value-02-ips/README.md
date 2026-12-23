# Multi-value Content-Encoding with br or zstd is decoded (IPS, --simulate-ips)

Four HTTP responses whose body carries `EVIL marker` under layered
encodings. Each Content-Encoding header has two values; clients such as curl
decode all of them:

- 40001: `gzip, br`
- 40002: `identity, br`
- 40003: `gzip, zstd`
- 40004: `gzip, gzip` (control, decoded before the fix too)

A multi-value header used to know only gzip, deflate and lzma: br and zstd
raised `ABNORMAL_CE_HEADER` and the body stayed encoded, so
`http.response_body` and `file.data` never saw the marker.

## Pcap

Crafted with `http_ce_gen.py` (scapy, brotli, python 3.14 zstd):

    python3 http_ce_gen.py input.pcap --flow "gzip, br|gzip,br" \
        --flow "identity, br|br" --flow "gzip, zstd|gzip,zstd" \
        --flow "gzip, gzip|gzip,gzip"

tshark decodes all four as HTTP.
