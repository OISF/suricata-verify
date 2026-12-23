# Description

DNS over HTTP/2: a DoH response is only complete at the end of its stream,
and its DNS message is decoded then. The DoH2 logger must not log the
transaction before: a server that sends HEADERS and DATA first and the
END_STREAM frame later (here in separate, separately acked segments) got
its transactions logged early, as a request without answers, and the
response itself was never logged.

IDS mode, with a client ACK after each server segment.

# PCAP

input.pcap is ../dns-over-http2/dns_over_https.pcap with the client ACKs
added by gen-pcap.py (scapy).
