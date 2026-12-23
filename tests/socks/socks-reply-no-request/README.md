# SOCKS5 server speaks first

After a completed greeting, the server sends unsolicited chunks without a
CONNECT. They must not put the parser into error: one carrier and one
`request_not_found` event are logged, not one per chunk. Capture by `../craft.py`.

- capture: built locally with `../craft.py`

Redmine: #4965
