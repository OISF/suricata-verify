eve-log `frame` events for UDP transactions.

The `frame` output type only walked the legacy flow container, which is
empty for a UDP tx-child parser, so DNS PDU frames were never logged. Pins
two UDP frame events (request toserver tx 0, response toclient tx 1) and
the four TCP frame events on the same flow, which the change leaves
unaffected.

Needs the frames-as-tx-children engine change (Redmine #5640, Suricata 9
dev). Traffic is `tests/dns/dns-frames/input.pcap`; `suricata.yaml`
enables the `frame` eve-log type.
