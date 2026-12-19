# dtls-hrr

DTLS 1.3 HelloRetryRequest.

CH (SNI first.example), HelloRetryRequest (ServerHello format, the reserved random, RFC 8446 4.1.3), CH with the cookie extension (message seq 1, SNI evil.example), ServerHello.

The HRR must not be taken for a handshake completion: all four messages are logged as transactions, and the second ClientHello is still inspected, so the SNI rule fires on it. The pre-fix build ended inspection at the HRR in bypass mode and logged the second hello uninspected (probe f1_hrr, note 53118).

Capture: `python3 ../dtls-basics/gen_pcap.py hrr input.pcap`.

In track-only mode the pre-fix build still logged both hellos and the
`dtls.sni` rule still fired: what stopped was inspection of the packet
payload, because the HRR completed the handshake for the stream
engine. The sid 1033 payload check pins that symptom directly; in
bypass mode the whole second half of the handshake goes unlogged, as
the pre-fix probe (f1_hrr) showed.
