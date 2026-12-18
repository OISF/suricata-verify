# dtls-hvr

DTLS 1.2 cookie exchange with a fresh second ClientHello.

CH (SNI first.example), HelloVerifyRequest, CH (message seq 1, cookie, SNI evil.example), ServerHello. The second hello is a new message (same record numbers, different message_seq and a longer body): it must be reassembled and inspected - a direction-blind handshake completion flag would have skipped it. All four messages are transactions in both encryption-handling modes (probe f1_hvr).

Capture: `python3 ../dtls-basics/gen_pcap.py hvr input.pcap`.
