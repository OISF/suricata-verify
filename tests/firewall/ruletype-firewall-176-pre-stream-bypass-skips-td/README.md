Expectation
-----------

A firewall `bypass` in the `pre_stream` hook is terminating: threat detection
rules must not be evaluated for that packet in the main detection pass. The
IP-only TD rule sid:100001 sets a hostbit; probe sid:100006 must not see it on
the second flow.

Pcap
----

Two HTTP flows from the same client, `GET /alpha` then `GET /beta`, 100ms
apart. A short gap matters: over a multi-second gap the host entry is pruned
between flows and the probe cannot see the bit either way.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/8459
