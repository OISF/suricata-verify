telnet.auth_result read at the result hook: one rule accepts on
"success", one drops on "failure". The capture logs in, then re-logs in
and fails, so both sides of the keyword are exercised on one flow and
the failed exchange is the one dropped.

  pcap: ../../telnet/telnet-03/telnet.pcap
