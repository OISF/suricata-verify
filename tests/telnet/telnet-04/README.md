Server data delivered together with EOF: a failed telnet login whose
result line is sent right before the server resets the connection,
so the client never ACKs it. The stream engine hands that data to the
app-layer in the same call that carries the EOF flag; the parser must
parse the data before it finalizes the open transaction. The
auth_result of the finished exchange is asserted directly: the
record is logged as a failure even though the result line rides
the call that carries EOF.

  python3 craft.py telnet.pcap   # regenerates the capture
