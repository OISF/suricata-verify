# A flood at next-in-line numbers cannot evict the hello

16 one-byte fragments of messages 1..16 delivered before a split
ClientHello at 0. Eviction runs by message number: the highest
number goes first under pressure, so the hello - the lowest
outstanding, the message the handshake waits on - survives floods at
any numbers in any order, and every drop that takes the flood's own
entries is flagged as `reassembly_overflow`.
