# dtls-certstatus

OCSP-stapled DTLS 1.2 flight, one message per datagram.

ClientHello, then ServerHello, Certificate, CertificateStatus (type 22) and ServerHelloDone each in their own datagram. CertificateStatus is a known handshake type: it is logged by type (certificate_status), and it must not raise the invalid_handshake anomaly an unknown type would (the parser learned the type with the 1.3 additions; RFC 6960/6347).

Capture: `python3 ../dtls-basics/gen_pcap.py certstatus input.pcap`.
