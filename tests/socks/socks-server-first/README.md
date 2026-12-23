# CONNECT reply and SSH banner in one segment

The server answers the CONNECT and appends the SSH banner in the same segment.
The banner bytes must not be read as a SOCKS PDU, and the tunnel must still be
claimed by SSH. What is not asserted here is the server version string: the
tunnel bytes sharing the grant segment are not replayed to the protocol taking
over, so the banner only reaches SSH from the next segment on.

- capture: built locally with `../craft.py`

Redmine: #4965
