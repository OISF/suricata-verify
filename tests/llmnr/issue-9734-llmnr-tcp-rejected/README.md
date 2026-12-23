# LLMNR over TCP after a rejected message

[Redmine #9734](https://redmine.openinfosecfoundation.org/issues/9734)

LLMNR over TCP uses the DNS over TCP parser. All three connections look up
`before` and `after`. The client port identifies what is different about each
connection:

- 41000: nothing (control).
- 41001: between the lookups, the client sends a header that announces a
  question, without the question.
- 41002: a message too short for a header follows the `after` query in the
  same segment. The event must be on a transaction of its own, not on the one
  of the valid query.

Each rejected message should raise `llmnr.malformed_data` without stopping
LLMNR logging or rule matching.

`gen_pcap.py` generates the capture with Scapy.
