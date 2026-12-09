# Test

Skip packet-dependent signatures in the transaction path

https://redmine.openinfosecfoundation.org/issues/9452

Pcap from oss-fuzz input
with the header snaplen lowered from 299776 to 262144 so that libpcap 1.8.1 (Debian 10) can open it.
