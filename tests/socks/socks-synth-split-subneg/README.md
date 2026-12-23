# One message across two segments: RFC 1929 block split inside the username field

The PDU straddles a segment boundary, so the parser must keep the frame open
and resume at the same offset. Wireshark's SOCKS dissector is not reassembly aware
and reports the stream as malformed, while the reassembled bytes are exact.



- capture: built locally with `../zeek-craft_socks.py` `--case split-subneg`;
  the handshake follows RFC 1928/1929, the addresses are documentation space (RFC 5737), and no bytes come from a Zeek capture
- content sha256: `5591254aeb6d4f39f079e19c838274363423132354ca543dcf36017906e8e433`

Redmine: #4965
