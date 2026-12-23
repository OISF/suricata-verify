A server that prints neither a success marker nor a rejection:
the failure markers are only consulted in the bounded window of
server lines after the password, and when the window elapses the
outcome the server never printed is not invented: the login stays
pending and the client's next lines are not promoted to commands.

  python3 craft.py telnet.pcap   # regenerates the capture
