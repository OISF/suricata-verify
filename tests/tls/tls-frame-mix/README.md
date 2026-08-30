# tls-frame-mix

POC tx-child frame model for TLS: the PDU frame of each TLS record is
owned by the (single) flow-lifetime transaction; frame detection runs in
the transaction pass. TLS has one tx per flow, so the tx-scoping negative
of the SMB tests maps to direction/frame-type scoping here.

- sid 1: frame-only rule (frame:tls.pdu), ClientHello record header
- sid 2: mixed rule (tls.sni + frame:tls.pdu)
- sid 3: negative, value mismatch (frame content absent)
- sid 4: negative, frame type/value mismatch (bytes exist in the PDU
  frames but not in the targeted tls.data frame)
