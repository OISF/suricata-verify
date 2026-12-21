RFB FailureReason frame, longer than max-string-len
===================================================

An RFB 3.8 VNC-auth handshake that fails with a 10000 byte reason, sent in
1400 byte segments. The parser keeps the first 4096 bytes (the default
`max-string-len`), sets `too_long_string` and ends the transaction on the
first segment. The pdu frame still spans the whole message, so a frame rule
matches the reason's tail (TAILMARK, 8008 bytes in) eight packets later.
`make-pcap.py` writes the capture.
