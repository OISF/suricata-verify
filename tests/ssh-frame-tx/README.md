SSH record frames owned by the transaction (tx-child model).

Pins the tx-known migration class for SSH: the `ssh.record.hdr`,
`ssh.record.data` and `ssh.record.pdu` frames are created in the frames
container of the connection's single transaction, so a rule that mixes an
`ssh.` keyword with a frame part is evaluated by the transaction pass.
Before the migration those frames sat in the flow-level container and such a
rule was rejected at load ("frame buffer ... is not created in the
transaction's frame container") and never matched.

Needs the frames-as-tx-children engine change (Redmine #5640, Suricata 9
dev). Traffic is `tests/ssh-newkeys/input.pcap`.
