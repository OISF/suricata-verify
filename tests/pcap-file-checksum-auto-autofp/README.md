# Test

`pcap-file.checksum-checks: auto` with the `autofp` run mode.

All TCP packets in the pcap have an invalid checksum, as in a capture from an
interface with checksum offloading. 300 of the first 1000 packets are TCP, so
more than 1/10th of the sample is invalid and auto mode has to switch checksum
validation off, whatever the timing of the worker threads is.

# Pcap

Synthetic: HTTP sessions and DNS queries between private and documentation
addresses.

# Ticket

https://redmine.openinfosecfoundation.org/issues/10344
