Description
-----------

Validate `detection_filter` with `track by_both`. The source/destination
address pair is unordered, so reverse-direction matches share a counter.
Different address pairs have independent counters, and alerts start only
after the configured count has been exceeded.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/9420
