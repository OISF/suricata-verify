# Response-side content-encoding events alert from the shipped rules (IPS, --simulate-ips)

Two HTTP responses with Content-Encoding values that raise app-layer events
on the response, loaded with `rules/http-events.rules` from the source tree:

- 40001: `gzip, gzip, gzip` (3 layers, above the default limit of 2):
  `http.too_many_encoding_layers`, sid 2221032
- 40002: `gzip, foo` (unknown coding): `http.abnormal_ce_header`, sid 2221033

Both rules used to be `to_server` only: they matched these response events
only in IDS mode, on a later client packet, and never with `--simulate-ips`.

## Pcap

Crafted with `http_ce_gen.py` (scapy):

    python3 http_ce_gen.py input.pcap --flow "gzip, gzip, gzip|gzip,gzip,gzip" \
        --flow "gzip, foo|gzip"
