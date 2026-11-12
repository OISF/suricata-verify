HPACK dynamic table evasion — per-name detection keywords bypass

The pcap contains 9 HTTP/2 streams (one per keyword). Each stream sends
two headers with the same name: the first via literal-with-incremental-indexing
(new name, enters dynamic table), the second via literal-without-indexing
(indexed name from dynamic table entry 62).

Pcap generated with gen_all_keywords.py (attached to the security report).

https://redmine.openinfosecfoundation.org/issues/9375
