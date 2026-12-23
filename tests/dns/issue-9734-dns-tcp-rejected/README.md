# DNS over TCP after a rejected message

[Redmine #9734](https://redmine.openinfosecfoundation.org/issues/9734)

All five connections look up `before.example` and `after.example`. The
client port identifies what is different about each connection:

- 40000: no intervening message (control).
- 40001: a [DSO Keepalive exchange](https://www.rfc-editor.org/rfc/rfc8490#section-7.1).
  Both messages are valid but unsupported and raise `dns.malformed_data`.
- 40002: a [cookie-only exchange](https://www.rfc-editor.org/rfc/rfc7873#section-5.4).
  The unsupported query raises `dns.malformed_data`; the response need not
  be rejected.
- 40003: the client sends an ordinary DNS response (QR set) instead of a
  request. The request parser should raise `dns.not_request`.
- 40004: a message too short for a DNS header follows the `after.example`
  query in the same segment. The event must be on a transaction of its own,
  not on the one of the valid query.

Each rejection should raise its own event without stopping DNS logging or
rule matching on the next lookup.

`gen_pcap.py` generates the capture with Scapy.
