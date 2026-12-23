A policy that decides with no rule involved: the app default policy
accepts at every hook, and the telnet command tx's response-complete
sub state is drop:flow. The command responses complete one by one and
the first completed span drops the flow.

  pcap: ../../telnet/telnet-01/telnet.pcap
