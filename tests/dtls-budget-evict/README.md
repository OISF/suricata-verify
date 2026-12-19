# A byte-budget eviction is never silent

Two 64 KiB Certificate-type messages queue first, A at number 1 and B
at 2, the split hello's first half arrives behind them, and B's last
fragment tips the queue past its 128 KiB byte budget. The trim that
follows has to drop somebody: by number, that is B, the highest, and
the drop raises `reassembly_overflow`. The old arrival-order trim
dropped the newest entry, which here is the hello itself, and flagged
nothing: on an unfixed build this capture logs no hello.
`dtls-budget-evict-rfc` is the control: B one fragment short, nothing
evicted, no events.
