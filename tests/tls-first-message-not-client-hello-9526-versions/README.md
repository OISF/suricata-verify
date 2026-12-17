# tls.first_message_not_client_hello: every protocol version

Redmine ticket: 9526

15 real handshakes captured on loopback with OpenSSL s_server/s_client
(1.0.2k for SSLv3, 1.1.1 for TLS 1.0 to 1.3) and Node.js with OpenSSL 3.5 for
X25519MLKEM768:

- SSLv3
- TLS 1.0
- TLS 1.1
- TLS 1.2: ECDHE, RSA key exchange, mutual authentication, session resumption
- TLS 1.3: default, without middlebox compatibility mode, HelloRetryRequest,
  mutual authentication, resumption with 0-RTT early data, X25519MLKEM768

The event is never raised, and every ClientHello is parsed.
