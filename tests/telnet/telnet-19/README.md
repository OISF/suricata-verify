A client line before any prompt the parser recognises, answered by a
password prompt. Without evidence of what the line was asked for, it must
not surface as a login name: it is redacted like a possible password, the
record carries no login and the exchange still completes on the result line.

  python3 craft.py telnet.pcap   # regenerates the capture
