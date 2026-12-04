# Test Purpose

Verify that SSDP accepts HTTP/1.1 token characters in header field names and
that a header line with an HTTP separator in its field name is skipped and
raises invalid_header, while the other headers of the message are still
logged.
