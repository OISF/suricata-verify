# A fragment flood cannot evict the hello in progress

A split ClientHello at message_seq 0 with the flood of one-byte
fragments of the fifteen next messages (2..16) delivered before it, so
the reassembly queue is full by the time the hello arrives. The queue
holds sixteen messages; eviction runs by message number and the newest
arrival among equals goes first, so this pressure eats the flood's own
tail - flagged as `reassembly_overflow` - and the hello, the lowest
outstanding number, is what remains. It completes and logs. Before the
fix, the trim dropped the newest entry by arrival order and flagged
nothing, and the hello was the newest thing in the queue at exactly
this moment.
