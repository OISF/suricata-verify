# Subnegotiation rejected

RFC 1929 answers a failed username/password check with 1, and the flow ends
there: two records, the second with response 1.



- capture: built locally with `../zeek-craft_socks.py` `--case auth-fail`;
  the handshake follows RFC 1928/1929, the addresses are documentation space (RFC 5737), and no bytes come from a Zeek capture
- content sha256: `5e437ee4785c1069c03f8b5f14ae1b7e7446ad7c474b44629e91bc88e6322cf6`

Redmine: #4965
