# dtls-frag-firstcert

ClientHello fragments, first fragment typed certificate.

The mirror case of dtls-frag-lastcert: the first fragment is typed certificate, so the reassembled message is logged as certificate under the first-type rule, and the SNI alert does not fire even though a client_hello header follows in the second fragment. This is what OpenSSL does too: it reassembles under the first fragment type and ignores later ones (probe f2_first_cert).

Capture: `python3 ../dtls-basics/gen_pcap.py frag-firstcert input.pcap`.
