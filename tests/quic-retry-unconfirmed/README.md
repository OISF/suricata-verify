# quic-retry-unconfirmed

A real ClientHello is followed by a valid-tag Retry visible only to the
sensor. A same-length decoy ClientHello under the derivable Retry keys is
inspected as an additional record and flagged with `quic.retry_unconfirmed`.
The real client's next Initial uses the pre-Retry keys, showing that the
Retry was not confirmed; the real hello remains logged and the decoy remains
an extra flagged record. This does not claim that the Retry was forged.

The capture contains valid encrypted QUIC v1 Initial packets and a Retry on
one UDP five-tuple (port 4434). The test checks the not-confirmed alert and
the decoy SNI in the flagged record.
