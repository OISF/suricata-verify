ENIP message frames owned by the transaction (tx-child model).

Pins the tx-known migration class for ENIP: `enip.hdr`, `enip.data`,
`enip.pdu`, `enip.cip` and `enip.enip.item` are created in the frames
container of the transaction their message belongs to, so a rule mixing an
`enip.` keyword with a frame part is evaluated by the transaction pass and
the frame alerts name the right (0-based) transaction. Before the migration
the frames sat in the flow-level container and such a rule was rejected at
load ("frame buffer ... is not created in the transaction's frame container")
and never matched. The frames of a message over `enip.max-tx` still live in
the flow container: there is no tx to own them.

Needs the frames-as-tx-children engine change (Redmine #5640, Suricata 9
dev). Traffic is `tests/enip-keywords/enip_cip_example.pcap`.
