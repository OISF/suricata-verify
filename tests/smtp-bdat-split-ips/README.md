## Purpose

A small BDAT message is split into 40-byte TCP segments behind an unknown command. The
last segment carries `EVILMARK`; in simulated IPS mode, the source-port-scoped `drop`
rule must drop the packet carrying that last chunk, rather than a later server reply.

The capture is the `smtp-bdat-rejected-interrupter` flow on port 40018, isolated so the
IPS assertion does not change the established IDS test's expectations.
