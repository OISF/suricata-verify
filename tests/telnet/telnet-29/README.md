The discard of a capped suboption finds its terminator even when
the IAC and the SE split across segments, and a big open slice
releases at its first line end past the option cap: the commands
after both are logged, in every segmentation alike.
Run in IPS mode as telnet-29b.

  python3 craft.py telnet.pcap   # regenerates the capture
