# Description

Every SACK block of an ACK counts towards the window of the stream it
acknowledges, not only the first one.

The server ACK reports two ranges it never reported before. Counting both,
the client window ends at 1801: the client segment ending there is in
window. A segment ending at 1901 is out of window either way.

# PCAP

Crafted with `gen.py`.
