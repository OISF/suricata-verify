# Redmine #9726: shared byte variable slots

`byte_extract` and `byte_math` previously allocated variable IDs independently.
The first keyword of each type therefore used slot 0, and the later keyword
overwrote the earlier value at inspection time.

The single UDP packet has payload `05 10 05 11`. A correct rule extracts
`k = 0x05` with `byte_extract` and computes `r = 0x11` with `byte_math`.

SIDs 1-4 reproduce the reported cases in the extract-then-math order. SIDs 5-6
add the reverse order and verify that a later `byte_extract` does not overwrite
the earlier `byte_math` result. Expected alerts are SIDs 1, 2, 4 and 5 only.

Regenerate the capture with `python3 generate.py` from this directory.
