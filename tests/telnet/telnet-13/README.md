Telnet record excerpt cap: a login exchange, then one command whose
output is 8602 bytes, more than the 8192-byte per-direction record
buffer. The excerpt keeps the first 390 output lines and the first
two bytes of the next, sets "truncated", and response_len keeps the
length of the whole span.

  python3 craft.py telnet.pcap   # regenerates the capture
