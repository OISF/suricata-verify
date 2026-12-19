--memory-analysis reports the allocator Suricata logged at startup and
a nonzero heap in use, or neither field when it logged that no
allocator's statistics are available. check.py derives the expected
allocator from LD_PRELOAD, as in memory-analysis-23.
