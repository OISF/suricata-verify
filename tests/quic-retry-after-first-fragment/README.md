# quic-retry-after-first-fragment

Only the first fragment of a split ClientHello is seen before a valid-tag
Retry. The post-Retry fragments complete the hello, and its SNI and JA4 must
be inspected and flagged `quic.retry_unconfirmed`. The capture uses valid
encrypted QUIC v1 Initial packets on one UDP five-tuple (port 443).

Ticket: https://redmine.openinfosecfoundation.org/issues/9228
