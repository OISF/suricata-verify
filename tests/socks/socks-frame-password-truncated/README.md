# Truncated RFC 1929 password produces no PDU frame alert

The capture ends in the middle of the password. The parser defers the PDU frame
until the complete login arrives, so no `frame:pdu` alert is expected and no
password bytes can appear in one. Capture by `../craft.py`.

Redmine: #4965
