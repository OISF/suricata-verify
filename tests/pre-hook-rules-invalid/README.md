Expectation
-----------

A packet has no flow yet in the `pre_flow` hook: `flowbits`, `flowint`,
`stream_size`, `bypass`, the flow state and direction options of `flow`, `tag` with `session`
and `threshold` with `track by_flow` are rejected in rules on it. `stream-event`
is rejected on the `pre_flow` and `pre_stream` hooks, as the stream engine
handles the packet after them. A rule on the `pre_stream` hook for a protocol
that does not include TCP is rejected, as only TCP packets reach that hook.
Rules 6 and 12 are valid.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
