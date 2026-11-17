# Test Purpose

Verify that ssdp:alive, ssdp:update and ssdp:byebye NOTIFY messages that carry
the headers required by their profile are parsed as separate transactions on
one multicast flow, expose their NT, NTS, USN, LOCATION and SERVER headers to
the sticky buffers, and raise no SSDP app-layer event.
