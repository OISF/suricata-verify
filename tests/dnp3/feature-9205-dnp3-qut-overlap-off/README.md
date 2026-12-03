# Redmine feature 9205 — real attack traffic, option off

Excerpt (113 packets around frames 113600–113760, TCP port 57777) of
`Attacks/attacks/testing/infrequent/master.pcap` from the 2017QUT_DNP3 dataset
(github.com/qut-infosec/2017QUT_DNP3; N. R. Rodofile, K. Radke, E. Foo, "Framework for SCADA cyber-attack
dataset creation", ACSW 2017), used with the authors' permission. The attacker's segment overlaps the
outstation's in sequence space with different octets, so the reassembled to-client stream starts with the
tail of a frame. The capture has no handshake, and this is the first to-client data Suricata sees, so it
cannot be told apart from a pickup that starts inside a frame: the parser resynchronizes as after a TCP gap,
without `dnp3.bad_start_bytes` or `dnp3.after_resync`, and logs the twelve transactions. With
`resync-on-link-error` set to `no`, protocol detection only checks offset 0, so the to-client direction is
not detected on its own (`APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION`).
`feature-9205-dnp3-qut-overlap-resync` runs the same capture with the option on.
