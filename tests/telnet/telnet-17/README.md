Telnet login with a banner line that opens like a login prompt, split
right after "Login: ". The prefix alone must not be taken for the prompt:
the line end decides, so the record shows one banner line in one data frame
and the login exchange opens at the real prompt. This is the same byte
stream as telnet-17b, segmented differently.

  python3 craft.py telnet.pcap   # regenerates the capture
