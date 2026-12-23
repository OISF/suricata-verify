# TLS handshake inside a CONNECT tunnel (real traffic)

No-auth SOCKS5, CONNECT by domain to www.google.com:443, then a real TLS
handshake carried in the tunnel, including a large record split over several
segments.

- capture: `zeek/zeek` commit `d57e0fed9d4543749da41ac668a11fb8c34ac4f5`, `testing/btest/Traces/socks-with-ssl.pcap`, used with attribution to the Zeek project
- bytes verbatim, no transform applied
- content sha256: `e725717961016eb5cea73c2e0ad2307edc0c18d9026cec067a05aa16f89278ac`



See `../../../LICENSE-THIRD-PARTY` for the licence these captures are
redistributed under and the manifest entry for this file.

Redmine: #4965
