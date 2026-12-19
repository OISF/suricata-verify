# http2-trailer-forbidden-repeats

The stream carries five complete trailer HEADERS blocks after the body,
each repeating the forbidden field `content-length`. HTTP/2 raised the
trailer_forbidden_field event per block, so this section logged the
anomaly five times (a stream can carry far more blocks). The event is
now raised once per transaction and direction, matching HTTP/1. A
HEADERS without END_HEADERS, and a CONTINUATION before the last, decode
no fields at all, so the repeat is made of complete blocks, not of a
split one. The last field, a good one, must still alert: the flood must
not stop parsing.
