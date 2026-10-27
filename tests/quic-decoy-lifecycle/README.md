# quic-decoy-lifecycle

Thirty-six UDP flows cover conflicting ClientHello halves in both orders,
valid ClientHello-prefix decoys, four/six unfinished decoy connections, and
0, 1, 127, 128, and 200 Initials that fail decryption before a real tail or a
new connection. Additional flows cover a 60-byte decoy with a tail-first split
hello, nine varying decoys before a whole hello, and 128 failed Initials
followed by four newer same-client-ID connections and the real tail. Two
additional flows pin the exact decoy-boundary orders in both directions and a
1700-byte ClientHello split into 34 small packets with the last two swapped.
Every flow must log `real.example` once. The capture also pins 128/200
`failed_decrypt` events per affected flow and the expected `error_on_data`
events for discarded conflicting data.

The deterministic capture uses raw-IP link type and valid encrypted Initial
and Retry packets. Regenerate it with `python3 writepcap.py`.
Ticket: https://redmine.openinfosecfoundation.org/issues/9228
