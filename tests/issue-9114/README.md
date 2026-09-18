# issue-9114

Reproducer for the `inspect.to_clear_queue` heap buffer overflow
(Redmine #9114).

The single-buffer inspect path appends the list id to
`det_ctx->inspect.to_clear_queue` on every setup while
`buffer->inspect == NULL` - including setups with `data == NULL`, one
extra append per candidate signature per packet - without a bound
check. `http.header`'s generic engine NULL-setups for every candidate
signature while the tx is still in the request-headers progress
state. With more `http.header` candidate rules in one transaction
than registered buffer types (`de_ctx->buffer_type_id` = queue
capacity), the append writes past the queue allocation;
`InspectionBufferClean()` then reads past it and writes past
`det_ctx->inspect.buffers[]` - heap corruption / crash.

Trigger traffic: an HTTP request whose header block is split over
two TCP segments.

On a vulnerable build Suricata crashes while processing the pcap and
this test FAILS (no alert output). On a fixed build the header block
completes, sid 1 matches `X-Pad` and the expected alert event is
output.

Run `./generate.py` to regenerate `test.pcap` and `test.rules`
(10k `http.header` candidates, enough to exceed `buffer_type_id` in
any build).
