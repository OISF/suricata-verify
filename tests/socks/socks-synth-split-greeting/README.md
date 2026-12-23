# One message across two segments: greeting split into `05` and `02 00 02`

The PDU straddles a segment boundary, so the parser must keep the frame open
and resume at the same offset. Wireshark's SOCKS dissector is not reassembly aware
and reports the stream as malformed, while the reassembled bytes are exact.



- capture: built locally with `../zeek-craft_socks.py` `--case split-greeting`;
  the handshake follows RFC 1928/1929, the addresses are documentation space (RFC 5737), and no bytes come from a Zeek capture
- content sha256: `d1103eb0887ac936757ea2b0653fcac9c9b5930492b55c87404bada1e72bbb32`

Redmine: #4965
