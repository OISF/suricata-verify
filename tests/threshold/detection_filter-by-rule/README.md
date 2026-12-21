Description
-----------

Validate `detection_filter` with `track by_rule`. Matches from different
source and destination addresses contribute to one counter per signature.
Separate signatures maintain independent counters, and alerts start only
after the configured count has been exceeded.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/9420
