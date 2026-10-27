# quic-concurrent-range-cap

A Client Initial carrying more CRYPTO ranges than the per-direction limit must report quic.crypto_frag_too_long instead of buffering every range.

All packets use the same UDP five-tuple. These deterministic synthetic captures contain valid encrypted Initial packets and exercise passive Hello extraction, not a complete TLS session.

Regenerate with `python3 util/gen-quic-connections.py` (requires cryptography).

Ticket: https://redmine.openinfosecfoundation.org/issues/9228
