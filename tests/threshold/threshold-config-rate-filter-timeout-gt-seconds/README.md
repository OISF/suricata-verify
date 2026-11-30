Redmine #2257: rate_filter does not honor "timeout" if it is longer than
"seconds".

The new_action is armed for "timeout" seconds, but housekeeping prunes the
threshold entry at "tv1 + seconds" without looking at the timeout, so the
drop stops after 1s instead of running for the configured 20s.

The filler traffic in input.pcap is not decoration: only the flow manager
prunes the threshold store, so capture time must not race ahead of it. See
generate-input.py for the timeline.

The yaml pins one detect thread for the same reason. With the default count
the buggy build can finish the file without pruning at all, and `runmode:
single` prunes at varying points, so the failure would wander.
