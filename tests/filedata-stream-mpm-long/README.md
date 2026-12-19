file_data streaming MPM prefilter (Hyperscan matcher)

the file_data prefilter feeds the
file bytes once, in order, to a Hyperscan/Vectorscan stream database instead
of re-scanning the current inspection window with the block-mode MPM on every
file update. Matches are replayed into the candidate list for the window the
block prefilter would have scanned, so alerts must be identical either way.

This test transfers a 600 KB SMTP attachment (8bit encoded, so the file bytes
are exactly the payload) in 1400-byte segments, with needles at the file
start, straddling a segment boundary in the middle, and at the very end, plus
a common pattern every 1000 bytes and one that is not present at all.

Regenerate the pcap with `python3 -I craft.py .`.
