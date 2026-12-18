# TLS HelloRetryRequest retry with ChangeCipherSpec

Ticket: 7016

Same HelloRetryRequest handshake as `tls-hello-retry-request`, but with
the record ordering seen in the wild: the server sends a middlebox
ChangeCipherSpec after the HelloRetryRequest ServerHello, and the client
sends one before the retried ClientHello (RFC 8446 D.4).

The retried ClientHello changes the SNI, keeping the length. RFC 8446
4.1.2 requires the retry to repeat the first hello's SNI, so a changed
value must raise `MULTIPLE_SNI_EXTENSIONS`. The change also makes the
test fail on builds that stop parsing handshake records after the CCS:
those only see the first hello and no anomaly.

Suricata keeps the first SNI in the log, so the logged value is the one
`tls.sni` detection already inspected. The retry's value is not used for
the log; the anomaly reports the mismatch.

## PCAP

`input.pcap` is the first 7 packets (SYN .. retried ClientHello) of the
Redmine #7016 attachment
`2230016-1715022109-192.168.0.34-59785-20.150.125.193-443.pcap`, with
the SNI in packet 7 changed from `steamcloudfrankfurt...` to
`xxxxxcloudfrankfurt...`. Regenerate it with
`python3 make-pcap.py <attachment.pcap>` (needs scapy).

`../tls-hello-retry-request/make-pcap.py` produces the same capture
without the CCS records and with an unchanged SNI.

## Checks

- one `MULTIPLE_SNI_EXTENSIONS` anomaly and one alert 2230016;
- TLS 1.3, SNI `steamcloudfrankfurt.blob.core.windows.net` (first hello);
- JA4 `t13d3213h1_85d9c3ed342d_e802cdec6a7f`;
- one ALPN entry, `http/1.1`.
