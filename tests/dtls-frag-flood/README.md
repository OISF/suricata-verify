# A far-ahead fragment flood cannot evict the hello in progress

A ClientHello split in two halves, with 16 one-byte fragments of
next-in-line messages at `message_seq` 2..17 delivered between them. The
reassembly queue holds 16 incomplete messages; when a 17th arrives,
the newest entry is dropped, not the oldest: the message that has
been waiting the longest is the one detection is after. The flood is
visible as `reassembly_overflow` and the ClientHello is completed and
logged. The control (same fragments back to back) is
`dtls-frag-flood-rfc`.

Before this fix, `trim()` evicted the oldest entry, so the flood
evicted the ClientHello in progress: nothing was logged, no alert, no
anomaly.

Capture: `python3 ../dtls-basics/gen_pcap.py frag-flood input.pcap`.
