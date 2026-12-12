Protocol detection must not bail out on a flow that was reset while the
detection engine was still running.

An HTTP request on port 443 has no exact matcher, so a probing parser has to
identify it. The server acknowledges short and resets, which leaves the stream
unanchored in sequence space while the request is still held. The flow has
carried a few hundred bytes, so detection must conclude http.
