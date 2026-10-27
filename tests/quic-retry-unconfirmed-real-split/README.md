# quic-retry-unconfirmed-real-split

A complete decoy ClientHello is followed by a valid-tag Retry and then a
different real ClientHello split across two Initials under the Retry keys.
The completing hello must be inspected with its SNI and JA4 intact and
flagged `quic.retry_unconfirmed`; the decoy remains an additional record.
The capture uses valid encrypted QUIC v1 Initial packets on one UDP
five-tuple (port 443).

Ticket: https://redmine.openinfosecfoundation.org/issues/9228
