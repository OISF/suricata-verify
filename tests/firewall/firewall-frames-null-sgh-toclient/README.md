# Description

Firewall mode with a ruleset that only has toserver rules. The toclient
packets then have no sig group, and detection must not dereference the
NULL sig group head when running the frame inspection.

https://redmine.openinfosecfoundation.org/issues/9115

# PCAP

Reuses the SSH session from `tests/ssh-newkeys`. The server flight
(pcap_cnt 7 and up) provides the toclient frames.
