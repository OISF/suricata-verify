# Description

A SIP request with invalid bytes in header values (a NUL byte in `From`,
invalid UTF-8 in `User-Agent`) must be parsed and flagged with the
`sip.invalid_header_value` event instead of failing the parser: the valid
request that follows on the same TCP flow must be parsed as well.

The invalid values are kept as seen on the wire, so the sticky buffers can
match on the raw bytes.

A response with valid non-ASCII UTF-8 in a quoted display name must not
raise the event.

# PCAP

Created with `create_pcap.py`.

# Ticket

https://redmine.openinfosecfoundation.org/issues/9294
