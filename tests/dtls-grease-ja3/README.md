# DTLS JA3 skips the sixteen GREASE values, and nothing else

A ClientHello that mixes GREASE (RFC 8701) with values that merely
look like it: two GREASE cipher suites (0x1a1a, 0x0a0a) and one that
only a nibble test would drop (0x1a0a), and likewise two extension
types, one GREASE (0x0a0a) and one look-alike (0x0a1a). The TLS
decoder skips exactly the sixteen `0xXaXa` values when it builds
JA3, because those vary per connection; the shared Rust helper the
DTLS and QUIC strings go through now calls the same exact set. The
JA3 string therefore lists the look-alikes (6666, 2586) and not the
GREASE values, `dtls.ja3`, `dtls.ja3.hash` and the eve `ja3` stay
stable and match what a JA3 reference computes from the same hello,
and the logged extension list keeps both kinds of entry: it is wire
data and belongs in eve (tls-parser folds any `0xXaYa` type to its
`grease` label there, 64250). The QUIC JA3 path uses the same
helper, so QUIC strings drop real GREASE values too.

Capture: `python3 ../dtls-basics/gen_pcap.py grease input.pcap`.
