# dtls-bad-record

The 53115 evasion case: invalid record then a valid hello.

An alert record, one datagram whose record header carries a TLS version (0x0303; no DTLS version matches), then a valid ClientHello (SNI evil.example) in the same flow. The invalid record is reported once - one invalid_record anomaly, and the empty transaction the record check leaves behind - and it must not stop the parsing: the hello is still logged and matched. Before the fix one bad datagram ended the flow and the hello evaded inspection.

Capture: `python3 ../dtls-basics/gen_pcap.py bad-record input.pcap`.
