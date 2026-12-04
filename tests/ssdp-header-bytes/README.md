# Test Purpose

Verify that SSDP header normalization removes only SP and HTAB, preserves
non-UTF-8 bytes for detection, and safely represents them in EVE output.
