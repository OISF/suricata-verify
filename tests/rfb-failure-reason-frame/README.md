RFB FailureReason frame
=======================

An RFB 3.8 VNC-auth handshake that fails: the server sends a failed
SecurityResult and the FailureReason in one segment, then the client sends 11
bytes and the server a second reason string. `make-pcap.py` writes the capture.

The test pins:

* the pdu frame of the FailureReason message (stream offset 34, 4 + 22 bytes)
  and a frame rule over it;
* the end of the transaction at the failure: the rfb record is logged on the
  packet that hands the failure to the parser, not at flow end;
* that nothing after the failure is parsed: no `confused_state` for the
  client's bytes, and no frame for the second reason string.
