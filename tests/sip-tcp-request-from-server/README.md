# Description

SIP call over TCP where the callee sends BYE and the caller answers with
200 OK, then the callee calls back with SDP in its INVITE and in the
answering 200 OK. Requests and responses must be parsed and inspected in
the actual flow direction.

Rules exercise all SIP sticky buffers, including prefilters for reverse
requests and responses, and reject BYE in the wrong flow direction.

# PCAP

Created with `create_pcap.py`, run from this directory.

# Ticket

https://redmine.openinfosecfoundation.org/issues/9234
