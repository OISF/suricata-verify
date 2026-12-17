A login-success session where `su` asks for a password with a prompt the
parser does not recognise ("Passwort: ") and the server turns ECHO on with
an IAC that arrives inside the same segment, right after the prompt text. The negotiation is never line
data wherever it falls: the password must be redacted in all three
segmentations, identically.

  python3 craft.py telnet.pcap   # regenerates the capture
