# dtls-plaintext-ack

Plaintext DTLS 1.3 ACK between the hellos.

CH (1.3), a content type 26 ACK record at epoch 0 (RFC 9147 7), then the ServerHello. The ACK body is a list of record numbers, not a handshake message, and carries nothing to log: it is consumed silently - no invalid_record anomaly, no transaction - and parsing continues: the ServerHello transaction is pcap 3, the datagram after the ACK.

Capture: `python3 ../dtls-basics/gen_pcap.py ack input.pcap`.
