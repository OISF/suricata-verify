# An eviction flood cannot evict the hello when it comes first

Control-order twin of `dtls-frag-flood`: the 16 one-byte fragments of
messages 100..115 arrive *before* the two halves of the ClientHello,
so the hello is the lowest number in the queue from the start.
Eviction runs by message number, highest first, so the pressure the
flood creates drops the flood's own newest entries, flagged as one
`reassembly_overflow` episode, and the hello completes normally.
