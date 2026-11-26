Telnet tx model: a realistic login exchange (success) followed by a
re-login (failure). The server prompts without a line end and waits;
the capture carries IAC commands (WILL, suboptions, EL, DO, an escaped
IAC). The checks pin the frame content of the prompts and the auth
result lines, the frame counts, the transaction count in the stats,
and one eve record per completed exchange (the login name and the
auth result).

  python3 craft.py telnet.pcap   # regenerates the capture
