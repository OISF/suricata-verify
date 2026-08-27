# DTLS real-world capture — DTLS 1.0 handshake

A real-world capture from [Redmine #1767 (Support DTLS protocol)](https://redmine.openinfosecfoundation.org/issues/1767).

A client (192.168.178.20:6000) completes a **DTLS 1.0** handshake against a
server (188.40.206.23) listening on the non-default port **7000**. The
capture includes a multi-record server datagram (ServerHello, Certificate and
ServerHelloDone in a single packet), the client key exchange / change cipher
spec / encrypted finished, a NewSessionTicket and the start of the encrypted
application data. An unrelated DNS flow is also present and must not be
reported as DTLS.

The test verifies:

- DTLS protocol detection on a non-default port (the test's
  `suricata.yaml` sets `app-layer.protocols.dtls.detection-ports.dp` to 7000).
- DTLS 1.0 (0xfeff) version detection from the hello, with the JA3 and
  JA3S fingerprints.
- The flow is reported as `dtls` and reaches the `established` state.
