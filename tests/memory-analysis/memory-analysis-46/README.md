The check before the rules load leaves out the packet pools, since
the number of workers isn't known yet. With one worker and a large
max-pending-packets, a limit that fits the estimate after thread
setup also passes the first check, whatever the number of CPUs.
