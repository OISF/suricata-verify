# quic-concurrent-merge-cap

Client Initial fragments that append to one range byte by byte must report quic.crypto_frag_too_long once the merge work budget is spent.

All packets use the same UDP five-tuple. These deterministic synthetic captures contain valid encrypted Initial packets and exercise passive Hello extraction, not a complete TLS session.

Regenerate with `python3 util/gen-quic-connections.py` (requires cryptography).

Ticket: https://redmine.openinfosecfoundation.org/issues/9228
