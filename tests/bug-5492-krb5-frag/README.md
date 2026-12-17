# bug-5492: KRB5 detection fails when the request starts with a 4-byte header segment

Redmine #5492: Kerberos traffic between a Synology NAS and a Windows AD
controller triggered `SURICATA Applayer Detect protocol only one direction
(non-SMTP)` on every flow.

The client sends the 4-byte KRB5 record header (pktlength) as its own TCP
segment, then the message body as the next segment. The KRB5 probing parser
returned `ALPROTO_FAILED` on buffers shorter than 15 bytes and the detection
framework masks a failed probing parser for the direction, so the toserver
direction was never detected as KRB5 while the response direction was. The
`applayer_detect_protocol_only_one_direction` event then fired, even though
KRB5 is a two-way protocol and both sides parse fine once the full request
is available.

`make-pcap.py` generates `input.pcap` from the real AS-REQ / KRB-ERROR
payloads of the ticket capture (two flows: one with the fragmented request,
one with the request in a single segment as control).
