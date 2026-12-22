# Description

SNI lists the TLS parser rejected, followed by an ALPN extension.

Before, a server_name entry of a type other than host_name, or a
host_name over 255 bytes, dropped the SNI and stopped the parsing of the
extensions that follow it: `tls.alpn`, the TLS version and JA3/JA4 were
taken from a truncated extension list. Go servers accept both lists.

- Flow 1: a name of type 1, then the host_name evil.example. Go skips the
  other name type and uses the host_name; so does Suricata now, with an
  INVALID_SNI_TYPE event.
- Flow 2: a 300 byte host_name. It is still not used as the SNI
  (INVALID_SNI_LENGTH), but the ALPN extension after it is parsed.
- Flow 3: the list holds the name of type 1 only, and the host_name
  evil.example follows the list inside the extension. Names are read
  from the list only: no SNI, an INVALID_SNI_TYPE event, ALPN parsed.
- Flow 4: the list length runs 10 bytes past the extension, the list
  holds the host_name evil.example. No SNI, a HANDSHAKE_INVALID_LENGTH
  event, ALPN parsed. Before, the SNI was taken.

OpenSSL, GnuTLS, NSS and Go reject a list that does not fill the
extension, so servers do not accept flows 3 and 4.

# Pcap

Crafted with `gen-pcap.py` (scapy). tshark parses the hellos, including
the name types and the ALPN lists; for flows 3 and 4 it reports the
bytes after the list and the list length past the extension.
