Telnet on port 23 whose first bytes carry no IAC sequence and no login
prompt at offset 0: the server sends a banner line first and the login
prompt appears later. Detection must still accept the flow on port 23
(port based detection); the probe must not require telnet specific data
at the start of the stream.

  python3 craft.py telnet.pcap   # regenerates the capture
