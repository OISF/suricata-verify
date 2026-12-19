# dtls-cid12-after

RFC 9146 tls12_cid records after a DTLS 1.2 handshake.

CH and ServerHello (1.2), then a content type 25 record at epoch 1 with a connection ID: a valid protected record, framed silently, no invalid_record anomaly and no transaction. The classic record layer counterpart of dtls-cid-after (probe f3_cid12_after).

Capture: `python3 ../dtls-basics/gen_pcap.py cid12-after input.pcap`.
