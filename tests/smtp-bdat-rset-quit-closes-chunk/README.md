Two sessions, each sending a complete BDAT chunk without ever closing the
message with `BDAT <n> LAST`. The first session drops it with `RSET` and then
starts a new message; the second drops it with `QUIT`. RFC 3030 4.3 lists both
commands as ending the message, so neither is the missing-LAST anomaly: the
sender is done with the chunked message either way.

The check that matters is that nothing is flagged. An engine that does not tell
a dropped message from an abandoned one raises `smtp.bdat_last_missing` in both
sessions, a false positive on ordinary traffic; `tests/smtp-bdat-last-missing`
covers the case where the sender moves on to `MAIL` instead, where the event is
correct. The message after the `RSET` must still get its own transaction and be
inspected, which is what the `email` fields in transaction 1 of session 41414
pin.

The capture also passes on the engine `main`, which tracks no chunked message at
all, so it guards the `RSET`/`QUIT` handling added with the chunked path rather
than acting as a negative control for the pre-fix engine.
