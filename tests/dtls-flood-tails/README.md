# Tail fragments of a flood cannot evict the hello either

The eviction flood in the shape of tail fragments (offset 9 of 10)
of fifteen messages, delivered before a split hello at 0. The
fragments queue like any other and the pressure eats the flood's own
highest message numbers, flagged as `reassembly_overflow`; the hello,
the lowest outstanding number, is what survives and it completes.
Eviction runs by number, not by arrival order or fragment offset, so
the shape of the pressure - heads, tails, either order, any numbers -
changes nothing about which message detection keeps.

Capture: python3 ../dtls-basics/gen_pcap.py flood-tails input.pcap
