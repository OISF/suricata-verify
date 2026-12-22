# Whole messages at wild numbers change nothing

A complete, well-formed ClientHello at a wild message_seq (40000),
followed by an honest split hello at 0. Complete messages are
delivered whatever their number and buy the sender nothing
downstream: both hellos log, no events.

Capture: python3 ../dtls-basics/gen_pcap.py farahead-whole input.pcap
