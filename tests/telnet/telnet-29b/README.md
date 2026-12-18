The discard of a capped suboption finds its terminator even when
the IAC and the SE split across segments, and stops at its byte
budget inside one big slice: the commands after both are logged.

  python3 craft.py telnet.pcap   # regenerates the capture
