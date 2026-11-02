# Description

DCERPC over TCP on a port without a probing parser, where the first segment
of the bind_ack, of the bind, or of both, is shorter than the 16 bytes of the
DCERPC header, with the SMB and IMAP parsers disabled. Protocol detection must
wait for the whole header to run the DCERPC probing parser, without relying on
the probing parsers of other protocols, and detect DCERPC in both directions.

# PCAP

Created with `create_pcap.py`.

# Ticket

https://redmine.openinfosecfoundation.org/issues/9233
https://redmine.openinfosecfoundation.org/issues/9474
