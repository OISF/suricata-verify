# An eviction flood cannot evict the hello when it comes first

Control-order twin of `dtls-frag-flood`: the 16 one-byte fragments of
messages 100..115 arrive *before* the two halves of the ClientHello,
so the hello is the newest entry at the limit exactly when the
overflow would bite. Fragment starts more than 64 numbers ahead of
anything delivered are the shape of the flood itself, not of a
session (real far-ahead messages arrive whole and are never queued):
they never enter the reassembly queue, one `frag_out_of_window` event
marks the episode, and the hello completes normally.
