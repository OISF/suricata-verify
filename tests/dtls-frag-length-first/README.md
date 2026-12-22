# The length decoy does not win by arriving first

The other ordering of `dtls-frag-length`: the 1-byte fragment claiming
`message_seq` 0 at a 10-byte total length arrives before the split
ClientHello at the same number. Two lengths coexist at one number,
so the attacker's ordering picks nothing: the hello completes and
logs, the decoy is flagged with `conflicting_retransmission` when the
hello starts at the taken number. Before the fix, the message in
progress was whichever came first and the hello died as "the
intruder": nothing logged, nothing alerted.

Capture: `python3 ../dtls-basics/gen_pcap.py frag-length-first input.pcap`.
