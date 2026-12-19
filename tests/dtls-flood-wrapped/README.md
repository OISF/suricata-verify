# A flood at wrapped-behind numbers cannot evict it either

The same flood at message_seq 40000..40015, numbers that wrap
arithmetic reads as "behind" anything recent. Eviction by number is
indifferent to that reading: these are simply the highest numbers in
the queue, they are what goes first under pressure, and the hello at
0 completes and logs.
