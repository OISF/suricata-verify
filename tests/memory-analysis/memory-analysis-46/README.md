The check before the rules load leaves out the packet pools, since
the number of workers isn't known yet. With one worker and a large
max-pending-packets, the estimate after thread setup is larger than the
first one by at least that worker's packet pool, whatever the number of
CPUs.
