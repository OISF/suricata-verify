Telnet login with a banner line that opens like a login prompt, sent
whole. The result must match telnet-17, where the same bytes are split
after "Login: ": segmentation cannot decide what the parser recognises.

  python3 craft.py telnet.pcap   # regenerates the capture
