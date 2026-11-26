Telnet command frames without frame logging and without a pdu rule:
the frame type the parser opens for its own bookkeeping is not
created, so the command response must still open a single frame and
the match in `ls -a`'s output must alert once, on that command's tx.

The same rule gives 14 alerts (13 on the ping tx) when the parser
reopens a frame on every parse call.

  pcap: ../telnet-01/telnet.pcap
