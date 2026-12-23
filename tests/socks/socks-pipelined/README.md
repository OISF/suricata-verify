# SOCKS5 pipelined greeting and CONNECT

The client sends its greeting and its CONNECT in one segment without waiting
for the method selection, then tunnels HTTP. Both handshake records must be
logged and the tunnel handed over. Capture by `../craft.py`.

- capture: built locally with `../craft.py`

Redmine: #4965
