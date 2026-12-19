# DTLS 1.3 offer answered with DTLS 1.2

A ClientHello offering DTLS 1.3 (RFC 9147 6) gets a plain DTLS 1.2
ServerHello: the fallback for a server without 1.3. The final
ServerHello settles the version of the session, so the ServerHello,
the client's ClientKeyExchange and the server's alert all log DTLS
1.2, and `dtls.version; content:"|fe fd|"` matches the transactions
in both directions after the settlement. Before the fix the client's
later messages kept the offered version and the rule only matched
the toserver side as DTLS 1.3.

Capture: `python3 ../dtls-basics/gen_pcap.py fallback input.pcap`.
