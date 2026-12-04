The result hook as the decision point: the login phases accept up to
the result, and a failure result drops the flow with the alert attached
to the drop record. The capture logs in successfully first, so this
also pins that the drop rule needs the outcome and not just the result
phase: the first exchange passes it, the failed re-login is dropped.

  pcap: ../../telnet/telnet-03/telnet.pcap
