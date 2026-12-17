Expectation
-----------

A firewall rule on a packet hook can use payload keywords. `drop:flow tcp:all`
with `content:"foobar"` (sid:1) is loaded into the `packet:filter` table, is
evaluated before the `accept:hook` rule that follows it in the file, and
inspects the reassembled stream: the client sends "hello foo" and "bar and "
in two segments, the rule drops the flow on the second one.

Pcap
----

Made with `gen.py` (scapy): TCP handshake, three client data segments ("hello foo",
"bar and ", "more data here\n"), each ACKed, and a FIN exchange.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/9224
