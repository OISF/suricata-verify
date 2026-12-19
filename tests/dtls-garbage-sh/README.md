# dtls-garbage-sh

ServerHello with an undecodable body, then a new ClientHello.

The hello header is valid but its body is 5 bytes, too short to decode (the length is in the handshake header, so this is a header-only record). It is logged as a server_hello by its header, and it must not end inspection: the next ClientHello (SNI evil.example) is still logged and matched (probe f1_garbage_sh).

Capture: `python3 ../dtls-basics/gen_pcap.py garbage-sh input.pcap`.

As with dtls-hrr, in track-only mode the pre-fix symptom is silent
packet inspection after the undecodable hello (sid 1033 pins it), not
a missing `dtls.sni` match.
