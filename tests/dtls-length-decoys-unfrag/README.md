# dtls-length-decoys-unfrag

Two one-byte length decoys claim the hello's message number (at
total lengths 10 and 11), then the client hello follows in one
unfragmented record - the shape honest clients send. A whole message
completes on arrival and needs no reassembly slot, so the length cap
must not refuse it: the hello is logged, `dtls.sni` matches and sid
1051 alerts. The decoy conflicts themselves still raise two
`conflicting_retransmission` events. Contrast
`dtls-length-decoys`, where the split hello is a third fragmented
length and is refused by design.

Capture: `python3 ../dtls-basics/gen_pcap.py length-decoys-unfrag input.pcap`
