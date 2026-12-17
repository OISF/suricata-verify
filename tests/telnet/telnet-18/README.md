A post-auth command line of exactly max-line-length bytes, with its CR LF
terminator in the next segment. The full line ends at the limit: it is a
complete line, not a clipped one, and the truncation flag must not depend
on where the segments fall. Same bytes as telnet-18b.

  python3 craft.py telnet.pcap   # regenerates the capture
