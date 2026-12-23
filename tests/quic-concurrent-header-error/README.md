# quic-concurrent-header-error

Datagrams whose QUIC header cannot be parsed are dropped with quic.error_on_header, and only the real handshake is logged as quic.

All packets use the same UDP five-tuple. These deterministic synthetic captures contain valid encrypted Initial packets and exercise passive Hello extraction, not a complete TLS session.

Regenerate with `python3 util/gen-quic-connections.py` (requires cryptography).

Ticket: https://redmine.openinfosecfoundation.org/issues/9228
