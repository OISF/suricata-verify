# Split ClientHello without interference

Control for `dtls-frag-flood`: the same ClientHello in the same two
fragments with nothing between them. One delivery, `evil.example`
logged and alerted, no anomaly events: the overflow protection is
only paid for under the flood.

Capture: `python3 ../dtls-basics/gen_pcap.py frag-flood-rfc input.pcap`.
