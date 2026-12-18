A server that prints neither a success marker nor a rejection:
the failure markers are only consulted in the bounded window of
server lines after the password, and when the window elapses and
the client types, that line is the first command and the login
result is a success.

  python3 craft.py telnet.pcap   # regenerates the capture
