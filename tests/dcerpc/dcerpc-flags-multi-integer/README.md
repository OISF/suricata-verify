Tests dcerpc.flags as a multi-integer over DCE/RPC-over-TCP.

The pcap (see dcerpc_flags_multi_integer_scapy.py) is one call whose request and
response are each split over two fragments. The flags of every fragment are kept
in order and per direction: [0x01, 0x02] for the request and [0x11, 0x12] for
the response.

The rules check that the flags of the first fragment are still there after the
last one was seen, and that index, all and count work on each direction.

Ticket: https://redmine.openinfosecfoundation.org/issues/8734
