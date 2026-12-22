# Rewriting a fragment range keeps the last bytes, visibly

The first range of a ClientHello delivered once, then fed
again with another hello's bytes. Within the contiguous
prefix the first bytes used to win silently; OpenSSL keeps the last
bytes everywhere, so now the queue does too - the rewrite replaces the
range and raises `conflicting_retransmission` wherever the bytes
disagree, in either order and in either part of the message. The
detected hello is the one whose bytes arrived last.
