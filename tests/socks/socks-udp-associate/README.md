# UDP ASSOCIATE request

A SOCKS5 client asks for a UDP association (command 3). The parser does not
implement BIND or UDP_ASSOCIATE, so it stops after recognizing the command: no
record for the request, and no parser error, because the framing is valid
SOCKS5. The relay leg is not followed either.

Generated with `../craft.py` (`case_udp_associate`).


- capture: built locally with `../craft.py`

Redmine: #4965
