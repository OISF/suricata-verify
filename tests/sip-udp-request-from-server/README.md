# Description

SIP call over UDP where the callee sends BYE and the caller answers with
200 OK, then the callee calls back with SDP in its INVITE and in the
answering 200 OK. Requests and responses must be parsed and inspected in
the actual flow direction, and logged with the correct source and
destination endpoints.

Rules exercise all SIP sticky buffers, including prefilters for reverse
requests and responses, and reject BYE in the wrong flow direction.
The UDP checks also require alerts on the packet carrying each message.

# PCAP

Created with `../sip-tcp-request-from-server/create_pcap.py --udp`, run from this directory.

# Ticket

https://redmine.openinfosecfoundation.org/issues/9234
