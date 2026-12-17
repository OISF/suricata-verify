The login exchange phase walk in both directions, with an alert on
every telnet login hook, on a login with a username prompt that
succeeds and is finalized at flow end. Pins which packet enters which
phase: the login prompt completes on packet 4, the password prompt
stays the current phase until the result line at packet 12, and the
to_server side completes on the password line rather than at the end of
the flow.

  pcap: ../../telnet/telnet-14/telnet.pcap
