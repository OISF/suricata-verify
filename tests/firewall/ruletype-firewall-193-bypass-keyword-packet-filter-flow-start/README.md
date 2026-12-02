Expectation
-----------

A `packet:filter` firewall `accept:flow` rule with `bypass` (sid:1,
`tcp:flow_start`) bypasses the first flow on the SYN. TD alerts for that packet
are discarded, the TD packet drop sid:100003 is not evaluated (probe sid:100007
must not see its hostbit), and later packets of the flow are not inspected.

Known limitation: IP-only TD rules run before `packet:filter`, so the hostbit
set by sid:100001 is seen by probe sid:100006 on the second flow. This is
expected to change once https://redmine.openinfosecfoundation.org/issues/9505
is fixed.

Pcap
----

Reused from ruletype-firewall-176-pre-stream-bypass-skips-td.

Ticket
------

Related to https://redmine.openinfosecfoundation.org/issues/8459.
