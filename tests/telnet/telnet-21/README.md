Command output is opt-in: a login and one command. The login
exchange is logged with its lines; the command record keeps only
the length of its response (`response_len`), the output lines stay
out unless app-layer.protocols.telnet.log-command-output is
enabled.

  python3 craft.py telnet.pcap   # regenerates the capture
