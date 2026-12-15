# Test Purpose

LDAP StartTLS: the client's first bytes after a successful StartTLS response
are its ClientHello, and they must reach the TLS parser. The LDAP parser used to
consume them, so the session logged no JA4 (or SNI, JA3).

## PCAP

Shared with `ldap-starttls`.
