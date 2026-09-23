# issue-9114-600-candidates

Second reproducer for the `inspect.to_clear_queue` heap buffer overflow
(Redmine #9114), pinning down what actually drives the overflow: the
number of `http.header` candidate rules relative to the queue capacity
(`de_ctx->buffer_type_id`, low hundreds) - 600 candidates is enough,
and the `flow:` keyword shape is irrelevant (matching rule here is
explicitly `flow:to_server`; non-matching fillers carry none).

Same root cause as `tests/issue-9114`: with the request header block
split over two TCP segments, every candidate signature's data callback
performs a NULL setup on the shared buffer slot while it is still
inactive, and the unbounded append overflows the fixed-size clear
queue. On vulnerable builds Suricata crashes (test FAILS, no alert
output); on fixed builds the sid 1 alert fires deterministically.

Regenerate artifacts with `./generate.py` (600 rules total).
