# Description

IPS mode variant of doh2-log-response-at-stream-end: each segment is parsed
as it arrives, so three of the four DoH responses reach the parser before
their END_STREAM frame. Each response must be logged once complete, with
its answers.

# PCAP

From the dns-over-http2 test.
