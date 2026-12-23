# BIND request

BIND (command 2) is not implemented, so parsing ends with the method selection.
A correct BIND sequence has a second reply with VER 0, which a parser must not
try to read as a SOCKS5 message.



- capture: built locally with `../zeek-craft_socks.py` `--case bind`;
  the handshake follows RFC 1928/1929, the addresses are documentation space (RFC 5737), and no bytes come from a Zeek capture
- content sha256: `21a0f1e9fb0e9c7b094f43ecd37f713200a9f14d5fbcd462f24db81a7a440c52`

Redmine: #4965
