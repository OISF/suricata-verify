# One message across two segments: DOMAIN CONNECT split between the length byte and the name

The PDU straddles a segment boundary, so the parser must keep the frame open
and resume at the same offset. Wireshark's SOCKS dissector is not reassembly aware
and reports the stream as malformed, while the reassembled bytes are exact.



- capture: built locally with `../zeek-craft_socks.py` `--case split-connect`;
  the handshake follows RFC 1928/1929, the addresses are documentation space (RFC 5737), and no bytes come from a Zeek capture
- content sha256: `942e509c666e27172610e749500d76b67fdb3701d8f9448df1d63d09b69ce953`

Redmine: #4965
