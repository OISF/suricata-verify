# A tail-fragment flood is a flood

The eviction flood of `dtls-frag-flood-first` sent as tail fragments:
one byte at offset 9 of ten, for messages 100..115, before a split
ClientHello. Passing the "this fragment ends the message" test is not
the same as being a whole message: only a fragment that carries the
message from offset 0 to its end is exempt from the window. The flood
never queues, the hello completes, the episode is one
`frag_out_of_window`.

Capture: `python3 ../dtls-basics/gen_pcap.py flood-tails input.pcap`.
