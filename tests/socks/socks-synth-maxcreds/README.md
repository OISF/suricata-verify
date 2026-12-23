# Credential fields at the protocol ceiling

uflen and plen are single bytes, so 255 plus 255 is the largest subnegotiation a
single message can carry.



- capture: built locally with `../zeek-craft_socks.py` `--case auth-maxcreds`;
  the handshake follows RFC 1928/1929, the addresses are documentation space (RFC 5737), and no bytes come from a Zeek capture
- content sha256: `557560c1c2991971608f727908bc20538089164d45740cbe6c0da6f96b2fe346`

Redmine: #4965
