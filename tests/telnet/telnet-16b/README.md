Telnet login where the server's IAC WILL ECHO splits after a complete
control message: the suboption negotiation arrives whole, the next IAC
breaks at its option byte. The record must match the whole-message login.

  python3 craft.py telnet.pcap   # regenerates the capture
