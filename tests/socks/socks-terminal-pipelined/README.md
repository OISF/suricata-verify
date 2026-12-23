# Terminal reply closes pipelined SOCKS transactions

A greeting and an RFC 1929 login arrive in one segment before the server selects
an unsupported method. Both transactions must be closed when the reply makes
the handshake terminal. The login must have no `response` field: closing its
lifecycle must not manufacture a reply. The login record must be emitted with
the terminal reply (packet 6), not deferred until the end-of-flow flush (packet
8). Capture by `../craft.py`.

Redmine: #4965
