# dtls-cid-after

Connection ID records after a DTLS 1.3 handshake.

CH and ServerHello (1.3), then a unified header record with the C bit set (RFC 9147 4.2.2 connection ID): after the epoch switch this is plausible protected traffic, so it must be framed silently - no invalid_record anomaly, no transaction. Before the fix every such record raised a false "invalid record" alert.

Capture: `python3 ../dtls-basics/gen_pcap.py cid-after input.pcap`.
