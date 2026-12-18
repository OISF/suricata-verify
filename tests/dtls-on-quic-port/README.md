DTLS protocol detection on a port QUIC also claims.

QUIC's probe accepts the leading bytes DTLS records start with, the
same shapes TLS records use - which is why the app-layer registers
TLS before QUIC. DTLS registers on the shared probe ports the same
way, so a DTLS hello on 443 with QUIC enabled is parsed as DTLS and
keeps its buffers and events.
