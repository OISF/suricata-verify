Telnet transaction limits, seen through detection: a successful
login followed by a pasted block of 4100 command lines. max-tx
counts open transactions and detection frees the completed ones, so
the burst allocates and logs every line and no overflow event is
raised - not even with max-tx set to 1. This case is the fix for
the false alert on benign command bursts; the drop at the retained
ceiling is verified by the parser unit test.

  python3 craft.py telnet.pcap   # regenerates the capture
