# SOCKS5 CONNECT with the tunnel request pipelined in

The client sends the CONNECT and its HTTP request in one segment, before the
server has even answered the CONNECT. The CONNECT must be logged and the
tunnelled request must be inspected; the rule matches on the raw stream, which
is what keeps this from being an evasion. Capture by `../craft.py`.

- capture: built locally with `../craft.py`

Redmine: #4965
