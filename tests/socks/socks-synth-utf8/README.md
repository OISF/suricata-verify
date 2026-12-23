# Non-ASCII credential fields

The username is UTF-8, so it is longer in bytes than in glyphs; the parser and
the logger must count bytes.



- capture: built locally with `../zeek-craft_socks.py` `--case auth-utf8`;
  the handshake follows RFC 1928/1929, the addresses are documentation space (RFC 5737), and no bytes come from a Zeek capture
- content sha256: `06c2639e3a644c3b9e6e8b0e097b91f6e6c328a86b5c36541c9e48f6c7d7730a`

Redmine: #4965
