# A valid RFC 1929 login split after the username

The complete login is sent in two segments. The completed PDU frame must still
match the username rule, while its payload ends before the password and the
SOCKS record keeps the password redacted. Capture by `../craft.py`.

Redmine: #4965
