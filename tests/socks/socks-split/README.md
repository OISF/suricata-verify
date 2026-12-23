# SOCKS5 PDUs split one byte per segment

Every handshake byte arrives in its own segment. Records must not depend on
segment boundaries: both records complete and the tunnel is handed over.
Capture by `../craft.py`.

- capture: built locally with `../craft.py`

Redmine: #4965
