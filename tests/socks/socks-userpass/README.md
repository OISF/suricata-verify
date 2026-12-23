# SOCKS5 username/password rejected

The server picks method 2 (0x02), the client sends RFC 1929 credentials, the
server refuses them with status 1. Password logging is turned on in this test's
`suricata.yaml`; `socks-tls` pins that the password is redacted with the
default configuration. Capture by `../craft.py`.


- capture: built locally with `../craft.py`

Redmine: #4965
