# telnet-11: max-line-length

The client's login line is far over `max-line-length` (5000 bytes with no
line end). The test lowers the limit to 100, so the truncation comes from
the clip itself, not the 512-byte exchange buffer cap. The line is clipped
to the limit and flagged with `truncated: true`; the rest of the line is
dropped up to the line end of the next line - the client's "secret" line
after the "Password: " prompt is dropped with it, so the exchange stays
pending.
