# The RFC-shaped cookie answer is no anomaly

Control for `dtls-decoy-ch`: the ClientHello answering the
HelloVerifyRequest is a new message (`message_seq` 1, RFC 6347 4.2.4).
Both hellos log normally and no `conflicting_retransmission` fires:
the digest check is not a hammer against honest reassembly.

Capture: `python3 ../dtls-basics/gen_pcap.py decoy-ch-rfc input.pcap`.
