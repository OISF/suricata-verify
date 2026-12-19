# DTLS hello keyword buffers

Checks the `dtls.ja4`, `dtls.ja3`, `dtls.ja3s` and `dtls.alpn` sticky
buffers on the DTLS 1.2 handshake capture shared with `dtls-basics`.

JA4 and JA3 describe the ClientHello: the cookie-carrying
retransmission matches again, and the ServerHello does not populate
either buffer. JA3S describes the ServerHello only. The ALPN buffer
matches the offered protocols in the ClientHellos and the one protocol
the server echoes in its ServerHello.
