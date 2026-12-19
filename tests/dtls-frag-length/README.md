# A length-conflicting fragment cannot kill the hello in progress

Between the two halves of a split ClientHello at `message_seq` 0, one
fragment claims `message_seq` 0 with a different total length. A
restart takes a new sequence number (RFC 6347 4.2.2), so this is the
round-1 decoy at fragment level: the message in progress is kept and
completes, the intruder is dropped, and the episode raises
`conflicting_retransmission` once. Before the fix the old fragments
were abandoned in favour of the decoy: the hello never completed,
nothing was logged, and no event was raised.
