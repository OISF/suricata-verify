Tests that the dcerpc.header sticky buffer and the dcerpc.hdr frame are
separate buffers.

The request of call_id 2 in the dcerpc-frag-coalesced flow is one transaction
made of three fragments (pfc_flags first, none and last). frame:dcerpc.hdr must
match the header of each fragment, while dcerpc.header only exposes the
latest header of the transaction. If both used the same buffer name, the frame
rules would be turned into transaction rules and only see the last fragment
header.
