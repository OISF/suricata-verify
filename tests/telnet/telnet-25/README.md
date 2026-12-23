Command output containing the bare `login:` shape does not fake a
re-login: only the waiting prompt (unanswered, at column zero)
closes a command and reopens the session.

  python3 craft.py telnet.pcap   # regenerates the capture
