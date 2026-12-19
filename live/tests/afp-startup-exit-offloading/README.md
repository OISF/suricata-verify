# Offload settings after a startup exit

Suricata turns off offloads such as GRO and GSO on its AF_PACKET
interfaces and turns them back on when it exits. Check that it also does
this when it exits during startup, after `--memory-analysis` and after a
memory limit is exceeded once the threads are set up.

The client script runs Suricata on two extra interfaces and compares
their `ethtool -k` output before and after each exit. The Suricata that
the runner starts only keeps the test environment up.
