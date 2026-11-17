# Test Purpose

Verify that SSDP messages using bare LF line endings, a mix of CRLF and LF,
or no blank line at the end of the header block are detected, parsed and
inspected like CRLF messages: the header values carry no stray CR and no
SSDP app-layer event is raised.
