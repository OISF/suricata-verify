# http-late-response-frame-ids

A mixed rule pairs a request keyword with `frame:http1.response`; the
response frame is created after the request side of the transaction
has reached its end state. The pending frame part must stay reachable
through the other direction's visits: with these timings the request
side gets no further visit that could complete the pairing.

* `sid 1`: mixed rule, request line + `RESPMARK` in the response frame.
* `sid 2`: frame-only control, alerts in all timings.

This variant inserts pure-ACK to-server packets between request and response, so a to-server visit sees the completed request before the response frame exists.

Expected: one alert for each sid, both on the response frame.

Regenerate: python3 gen.py input.pcap

These rules mix a regular app-layer keyword with a `frame:` part:
main validates that combination against its flow-container frame model
and rejects it at load ("can't mix app-layer buffer and frame
inspection"), so the test needs the tx-child model build.
