# DTLS fragments keep their first fragment's type (RFC 6347 4.2.2)

ClientHello fragments with the last one retyped `certificate`.
DTLS identifies a handshake message by number and length, and its
type is the one its first fragment carried - the message logged
here is the ClientHello, SNI and all, exactly as the endpoints
assemble it. The type disagreement is a rewrite attempt and raises
`conflicting_retransmission` (sid 2245003). The bytes of the
completing fragment win over what was stored at the same range, as
they do in OpenSSL, so the body is the honest hello.
