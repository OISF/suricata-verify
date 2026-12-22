Tests dcerpc.flags as a multi-integer over DCE/RPC-over-UDP.

The pcap (see dcerpc_flags_multi_integer_udp_scapy.py) is one call with a
request in three fragments and a response in two. The flags of every fragment
are kept in order and per direction: [0x04, 0x24, 0x06] for the request and
[0x04, 0x06] for the response.

The rules go over the index values, subslices and count of the multi-integer
syntax.

Ticket: https://redmine.openinfosecfoundation.org/issues/8734
