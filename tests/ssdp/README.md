# Test Purpose

Verify a compliant unicast M-SEARCH and its search response on one UDP flow:
the request and response are logged with their start line and headers, the
SSDP sticky buffers match in their supported directions, and no SSDP
app-layer event is raised.
