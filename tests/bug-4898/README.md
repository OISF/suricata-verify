# Bug 4898: Ensure detection events are logged

Redmine: https://redmine.openinfosecfoundation.org/issues/4898
(subtask of [#4482](https://redmine.openinfosecfoundation.org/issues/4482))

When the file decoder or detection engine raised an event via
`DetectEngineSetEvent`, the event landed in `det_ctx->decoder_events` and
then went nowhere.  It wasn't cleared between packets, wasn't copied into
`p->app_layer_events`, and never made it to EVE output.  The fix moves
the events to `p->app_layer_events` before each transaction is inspected
and at the end of each detection run, so events appear as EVE anomalies
regardless of whether any rule matched them.

## Test cases

### bug-4898-01

The scenario the parent bug (#4482) doesn't cover: an event is raised,
but no `app-layer-event` rule is loaded to match it.  Under the old
code, there would be no trace of the event anywhere in the output.  With
the fix in place, `file.Z_DATA_ERROR` still shows up as an EVE anomaly
from the move in `DetectRunCleanup`, so logging doesn't depend on a rule
matching the event.

## Coverage notes

The non-leakage aspect of this fix (events from packet N not bleeding
into packet N+1) is already covered by `bug-4482-05`.  `bug-4482-15`
checks that `detect.TOO_MANY_BUFFERS` is logged.
