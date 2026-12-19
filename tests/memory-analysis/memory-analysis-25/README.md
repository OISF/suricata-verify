--memory-analysis with a capture source creates the threads, measures
what they allocate during setup and reports their count by type: one
packet thread (W) in single runmode, plus the management threads. It
exits before any packet is processed, so no alert or EVE event is
written.
