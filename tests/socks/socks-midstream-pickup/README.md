# Midstream pickup at a CONNECT

The engine sees no handshake and no greeting: the first byte is the start of a
CONNECT request. The parser must not assume the conversation started at a
greeting. Midstream session pickup is off by default, so the test enables
`stream.midstream`.

Generated with `../craft.py` (`case_midstream_pickup`).


- capture: built locally with `../craft.py`

Redmine: #4965
