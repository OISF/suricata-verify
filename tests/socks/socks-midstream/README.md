# SOCKS5 CONNECT captured midstream

The sensor joins a flow whose greeting it never saw. The first message is a
complete CONNECT and must be read as one, with no greeting record made up.
Capture by `../craft.py`.

- capture: built locally with `../craft.py`

Redmine: #4965
