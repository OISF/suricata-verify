# quic-retry-unconfirmed-teardown

An unconfirmed Retry with an incomplete pre-Retry ClientHello and a complete post-Retry hello must inspect and flag the completed hello before teardown.

All packets use the same UDP five-tuple. These deterministic synthetic captures contain valid encrypted Initial packets and exercise passive Hello extraction, not a complete TLS session.

Regenerate with `python3 util/gen-quic-connections.py` (requires cryptography).

Ticket: https://redmine.openinfosecfoundation.org/issues/9228
