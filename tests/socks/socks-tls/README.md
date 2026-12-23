# Test Purpose

Test the full SOCKS5 handshake: method selection with username/password
chosen, the RFC 1929 subnegotiation, then a CONNECT to an IPv4 target, and
that the tunnelled TLS is handed over to protocol detection.

## PCAP

SOCKS5 client connecting to port 443 through a proxy, method selection with
username/password chosen, RFC 1929 subnegotiation, then TLS over the tunnel.

- capture: contributed to OISF/suricata-verify#2195 for this feature; bytes unchanged

Redmine: #4965
