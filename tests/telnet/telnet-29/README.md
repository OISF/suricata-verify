The discard of a capped suboption finds its terminator even when
the IAC and the SE split across segments, and stops at its byte
budget inside one big slice: the commands after both are logged.
Run in IPS mode as telnet-29b.

  python3 craft.py telnet.pcap   # regenerates the capture
