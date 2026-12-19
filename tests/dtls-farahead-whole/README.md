# A whole message at a wild number cannot close the window

A complete ClientHello at `message_seq` 40000 (complete messages are
delivered whatever their number), followed by an honest split
ClientHello at 0. Complete messages are exempt from the reassembly
window and the window baseline slides with in-window deliveries only,
so the wild number changes nothing for what follows: both hellos log,
no events. Before the fix, one packet here made every later fragment
start look far-ahead for the rest of the direction, silencing its
handshake.

Capture: `python3 ../dtls-basics/gen_pcap.py farahead-whole input.pcap`.
