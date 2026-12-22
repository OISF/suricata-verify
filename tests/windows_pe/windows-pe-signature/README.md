Tests the Authenticode signing-certificate options of the `exec.windows`
keyword. The signed PE embeds a PKCS#7 certificate table; the fixture also
carries an unsigned PE. Verifies the bare `signature` presence flag,
`cert_thumbprint` (exact and a negative test), `cert_serial`
(separator-insensitive, and with a leading `00` sign byte), and
`cert_subject`/`cert_issuer` substring matches, including a quoted subject
that contains a comma,
plus the `executable.signed` EVE field for both signed and unsigned files.

The signing certificate is matched but not cryptographically verified. The
`input.pcap` is a frozen fixture built with a fixed key so the
certificate thumbprint does not change.
