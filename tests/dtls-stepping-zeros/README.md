# A walk of whole messages buys the attacker nothing

513 whole zero-length messages in a single record, each at 64 times
its index, then a split hello at 0. These are complete, well-formed
deliveries at numbers nothing else touches; the hello is simply the
lowest outstanding number and it completes, quietly. There is no
baseline for such a walk to move any more.
