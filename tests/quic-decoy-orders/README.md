# quic-decoy-orders

Thirteen UDP flows cover a decoy before a complete ClientHello, a decoy between
both halves in either order, a valid partial hello after a decoy, and four or
six unfinished decoy connections before or after the real connection. The real
SNI must be logged once per flow. Conflicting packets must raise
`quic.error_on_data` without losing the real hello; four such events are
expected.

The deterministic capture contains valid encrypted Initial and Retry packets
and uses raw-IP link type. Ticket: https://redmine.openinfosecfoundation.org/issues/9228
