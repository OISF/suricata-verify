# Description

SIP header values may contain UTF-8 characters and, in a quoted string or a
comment, control characters escaped in a quoted-pair (RFC 3261 section 25.1).

A request and a response with such header values are sent over TCP, each
followed by a plain message on the same flow. All four messages must be
parsed, with no parser error, and the header values must be available to the
`sip.from`, `sip.to` and `sip.user_agent` keywords.

# PCAP

Created with `create_pcap.py`.

# Ticket

https://redmine.openinfosecfoundation.org/issues/9283
