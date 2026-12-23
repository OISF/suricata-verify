# Failed subnegotiation closes the exchange

RFC 1929 requires the server to close after a nonzero status. The capture contains
a nonstandard second authentication attempt to pin that the parser stops after the
failure: no retry record or successful retry response is logged.



- capture: built locally with `../zeek-craft_socks.py` `--case auth-retry`;
  the handshake follows RFC 1928/1929, the addresses are documentation space (RFC 5737), and no bytes come from a Zeek capture
- content sha256: `2261d6a778a5c43fec1407973e532c4cf6d25f2e7ebc31645656bbd52f522e20`

Redmine: #4965
