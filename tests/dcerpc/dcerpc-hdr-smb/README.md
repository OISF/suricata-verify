Tests the dcerpc.hdr sticky buffer for DCERPC carried over SMB.

The buffer exposes the 16-byte connection-oriented DCERPC header of the
SMB-carried DCERPC record per direction: the request-side header on to_server
and the response-side header on to_client. Uses the dcerpc-smb-ctxid flow
(bind / bind_ack / request / response over SMB) to match each header, to
confirm direction isolation (a request-header pattern must not match on
to_client), and that the buffer can be used from an smb rule.
