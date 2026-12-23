# Frame alerts do not expose RFC 1929 passwords

A `frame:pdu` rule matches the username in an RFC 1929 request. The alert's
frame payload ends before the password bytes, and the SOCKS record keeps the
password redacted. The capture is reused from `socks-userpass`.

Redmine: #4965
