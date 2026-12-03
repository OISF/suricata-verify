# TLS HelloRetryRequest, SNI only in the retried ClientHello

Ticket: 7016

Same HelloRetryRequest handshake as `tls-hello-retry-request-ccs`, but
the first ClientHello's `server_name` extension type is rewritten to the
GREASE value 0xfafa, so the first hello carries no SNI while the retried
one does.

RFC 8446 4.1.2 requires the retry to repeat the first hello, apart from
key_share, cookie, early_data and padding. Adding an SNI is therefore a
change and has to raise `MULTIPLE_SNI_EXTENSIONS`. The first hello's
empty SNI is kept, so no SNI is logged and detection never sees a value
it did not inspect.

The CCS records stay in the capture, so this also pins that the retried
hello is parsed after the middlebox ChangeCipherSpec: before the parser
fix the retry was skipped and no anomaly was raised.

## PCAP

`input.pcap` is the first 7 packets of the Redmine #7016 attachment
`2230016-1715022109-192.168.0.34-59785-20.150.125.193-443.pcap`, with
the first ClientHello's SNI extension type set to 0xfafa. Regenerate it
with `python3 make-pcap.py <attachment.pcap>` (needs scapy).

## Checks

- one `MULTIPLE_SNI_EXTENSIONS` anomaly and one alert 2230016;
- no `tls.sni` in the TLS record;
- TLS 1.3, JA4 `t13d3213h1_85d9c3ed342d_e802cdec6a7f`;
- one ALPN entry, `http/1.1`.
