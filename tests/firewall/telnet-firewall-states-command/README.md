The command tx phase walk, on a session that sends several commands
after the login. The response phase is current for the whole span, so
it is evaluated on every server packet of it; the span closes when the
next client line opens the next command, and the last one closes at
flow end.

  pcap: ../../telnet/telnet-01/telnet.pcap
