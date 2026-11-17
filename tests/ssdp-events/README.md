# Test Purpose

Verify that each SSDP app-layer event (missing_required_header,
duplicate_header, invalid_notification_subtype, too_many_headers,
malformed_data and invalid_header) is raised on the transaction of the
datagram that violates it, and that data after the blank line raises no
event. Messages with a semantic violation, an invalid header line or data
after the blank line are still logged and inspected: both occurrences of a
repeated header are exposed to the sticky buffer, and the headers after an
invalid header line are kept, while headers past the 64 header limit are
neither inspected nor logged.
