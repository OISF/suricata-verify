Tests dcerpc.flags as a multi-integer on DCE/RPC carried over SMB.

Reuses the smb-dce_iface capture. It has a bind and three requests, and their
responses, all unfragmented with pfc_flags 0x03. So every transaction must hold
exactly one value per direction. This guards against storing the flags of a PDU
more than once.

The capture has no fragmented DCE/RPC PDUs.

Ticket: https://redmine.openinfosecfoundation.org/issues/8734
