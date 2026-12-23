# No acceptable methods (0xFF)

The client offers only GSSAPI and the server answers 0xFF. The value is logged
as is, and nothing after it is parsed.



- capture: built locally with `../zeek-craft_socks.py` `--case nomethod`;
  the handshake follows RFC 1928/1929, the addresses are documentation space (RFC 5737), and no bytes come from a Zeek capture
- content sha256: `172346d7a726c808e767cc7ea69ed89177422dd6fa9538cb1ce495851f0e4a9c`

Redmine: #4965
