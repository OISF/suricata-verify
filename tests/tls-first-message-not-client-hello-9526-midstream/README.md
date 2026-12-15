# tls.first_message_not_client_hello: mid-stream pickup is exempt

Redmine ticket: 9526

A real TLS 1.2 session (OpenSSL 1.1.1 s_server and s_client, ECDHE-RSA) with
the capture starting at the client's ClientKeyExchange, picked up with
stream.midstream enabled. The first client record the engine sees is a handshake
record of type 16, but the stream did not start there, so the check must not run.
