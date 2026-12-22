Checks that the response truncation state is cleared for a line the response
parser rejects.

The server answers USER with 100 bytes of whitespace while max-line-length is
64, so the line is truncated and then parsed to nothing. A truncation state
that survives that line costs the next reply: it is taken for the tail of the
truncated one and discarded. The test looks for the 230 and 221 replies that
follow, and for neither of them being reported as truncated.

Issue: 8880
