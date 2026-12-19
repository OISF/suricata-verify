# DTLS 1.0 draft (record version 0x0100) capture

Real-world capture (`snakeoil`, 2006) of a DTLS 1.0 handshake produced by
**OpenSSL pre 0.9.8f**, which used the *pre-standard* DTLS draft record
version **`0x0100`** instead of the final DTLS 1.0 value `0xfeff`.

The handshake is a complete, valid DTLS 1.0 exchange whose record and
message layout is identical to the final DTLS 1.0 (RFC 4347) — only the
record layer version field differs:

    ClientHello
    HelloVerifyRequest            (cookie exchange, empty cookie)
    ClientHello (retransmitted)
    ServerHello, Certificate, ServerHelloDone
    ClientKeyExchange, CCS, Finished
    CCS, Finished
    Application Data x3

The DTLS parser accepts the draft record version `0x0100` (in addition to
the final versions `0xfeff` / `0xfefd`) and reports the version as
"DTLS 1.0 draft", distinct from the final DTLS 1.0. The test's
`suricata.yaml` sets the DTLS detection port to the capture's server
port (4433).

The test verifies:

- DTLS detection of the draft-version handshake.
- ClientHello parsing with the draft DTLS version and JA3 fingerprint
  (and the retransmitted ClientHello after the cookie exchange).
- HelloVerifyRequest and ServerHello (JA3S) logging.
- The flow is reported as `dtls` and reaches the `established` state.
