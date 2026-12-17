Telnet login where the server's IAC WILL ECHO splits at the segment
boundary: the negotiation's last byte starts the next segment. The exchange
must complete identically to the whole-message case, with no parser error:
holding one byte of a control sequence cannot lose the transaction.

  python3 craft.py telnet.pcap   # regenerates the capture
