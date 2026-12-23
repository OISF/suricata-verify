# SOCKS5 CONNECT answered with a reset

A CONNECT that is never answered must not log a `connect.response` field at
all, not merely omit `response: Success`. Capture by `../craft.py`.

- capture: built locally with `../craft.py`

Redmine: #4965
