# Test Purpose

Test that a SOCKS5 session to a domain name target is parsed and logged, and
that the tunnelled HTTP is handed over to protocol detection.

## PCAP

SOCKS5 greeting, CONNECT to a `.onion` domain on port 80, then HTTP over
the tunnel.

- capture: the SOCKS5 session attached to Redmine #4965, as first submitted in OISF/suricata-verify#2195; bytes unchanged

Redmine: #4965
