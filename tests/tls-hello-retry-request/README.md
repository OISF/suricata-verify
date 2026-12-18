# TLS HelloRetryRequest retry

Ticket: 7016

A TLS 1.3 server can answer the first ClientHello with a
HelloRetryRequest: a ServerHello whose random is the fixed value
`cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c`
(RFC 8446 4.1.3). The client then sends a second ClientHello for the
same handshake (RFC 8446 4.1.2), repeating its extensions including SNI.

Suricata treated the retried ClientHello as a second hello and raised
`MULTIPLE_SNI_EXTENSIONS` on the repeated SNI. It also appended the
retried hello's ciphers, extensions and ALPN to the first hello's
handshake params, corrupting JA4 and duplicating ALPN.

## PCAP

The capture is from the Redmine #7016 attachment
`2230016-1715022109-192.168.0.34-59785-20.150.125.193-443.pcap`.
`input.pcap` holds the first 7 packets with the optional middlebox
ChangeCipherSpec records removed, so the retried ClientHello is parsed
on unfixed builds. Regenerate it with
`python3 make-pcap.py <attachment.pcap>` (needs scapy).

The related `tls-hello-retry-request-ccs` test keeps the CCS records to
cover the real-world record ordering.

## Checks

- no `MULTIPLE_SNI_EXTENSIONS` anomaly or alert 2230016;
- TLS 1.3, SNI `steamcloudfrankfurt.blob.core.windows.net`;
- JA4 `t13d3213h1_85d9c3ed342d_e802cdec6a7f` (matches tshark);
- one ALPN entry, `http/1.1`.
