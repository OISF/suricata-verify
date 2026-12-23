# quic-concurrent-trial-fanout-cap

Five empty-SCID connections: oldest unfinished connections are tried first, so every server Initial decrypts and every SNI logs without a failed_decrypt event.

All packets use the same UDP five-tuple. These deterministic synthetic captures contain valid encrypted Initial packets and exercise passive Hello extraction, not a complete TLS session.

Regenerate with `python3 util/gen-quic-connections.py` (requires cryptography).

Ticket: https://redmine.openinfosecfoundation.org/issues/9228
