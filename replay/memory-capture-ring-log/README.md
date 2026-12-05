With live AF_PACKET capture, each capture thread logs its ring
parameters once. The thread counts its ring for the memory estimate
before the socket opens, without logging, and logs the parameters when
it sets the ring up.
