# Tab separated Content-Encoding values are decoded (IPS, --simulate-ips)

Two HTTP responses whose body carries `EVIL marker` under two encodings,
listed with a tab after the comma (allowed as OWS; curl decodes both):

- 40001: `gzip,<TAB>br`
- 40002: `gzip,<TAB>zstd`

The values used to be split on commas and spaces only: the tab stayed in
`<TAB>br`, which then counted as an unknown coding, and the body was
inspected encoded.

## Pcap

Crafted with `http_ce_gen.py` (scapy, brotli, python 3.14 zstd; `\t` in
the header value is a tab):

    python3 http_ce_gen.py input.pcap --flow 'gzip,\tbr|gzip,br' \
        --flow 'gzip,\tzstd|gzip,zstd'

tshark decodes both as HTTP.
