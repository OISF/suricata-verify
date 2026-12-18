# dtls-cid-first

C-bit record as the first datagram, then a valid ClientHello.

An alert record, a unified header record with the C bit set before any handshake (its length cannot be trusted yet, so the record is skipped as noise), then a valid ClientHello (SNI evil.example) that must still be inspected and matched: the unreadable record must not poison the flow (probe f3_cid_first).

Capture: `python3 ../dtls-basics/gen_pcap.py cid-first input.pcap`.
