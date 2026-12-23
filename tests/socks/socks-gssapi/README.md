# SOCKS5 method the parser does not implement

The server picks GSSAPI (method 1). The tunnel data must not be mistaken for an
RFC 1929 subnegotiation: exactly one record, no `auth_userpass`. Capture by
`../craft.py`.

- capture: built locally with `../craft.py`

Redmine: #4965
