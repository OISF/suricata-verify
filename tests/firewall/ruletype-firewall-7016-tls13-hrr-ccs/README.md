# TLS 1.3 HelloRetryRequest CCS firewall state

Ticket: 7016

A TLS 1.3 HelloRetryRequest with the middlebox-compatibility
ChangeCipherSpec records: server CCS after the HelloRetryRequest,
client CCS before the retried ClientHello.

For firewall `tls:client_data` hooks the CCS is not the data boundary:
the client only enters `client_data` on its first Application Data
record. The test asserts the hook fires at packet 16 and not at packet
7 (client CCS) or packet 5 (server CCS). On unfixed builds the client
CCS moves the client to `client_data`, so the hook fires at packet 7.

`input.pcap` is packets 1-16 of the Redmine #7016 attachment
`2230016-1715022109-192.168.0.34-59785-20.150.125.193-443.pcap`;
regenerate it with `python3 make-pcap.py <attachment.pcap>`.

`suricata.yaml` accepts packets and app states by default; `firewall.rules`
accepts the earlier TLS states so the app filter walks to `client_data`,
which is the only alerting rule.
