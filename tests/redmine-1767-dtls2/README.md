# DTLS real-world capture — DTLS 1.2 with fragmentation and retransmissions

A real-world capture from [Redmine #1767 (Support DTLS protocol)](https://redmine.openinfosecfoundation.org/issues/1767).

A client (192.168.2.90) performs several DTLS handshakes against a server
(192.168.1.61) listening on the non-default port **12346**. Each handshake
begins with a ClientHello that is fragmented across two datagrams and must be
reassembled before parsing. The capture also contains retransmitted
handshake attempts on fresh source ports and fatal alerts.

The test verifies:

- DTLS protocol detection on a non-default port (the test's
  `suricata.yaml` sets `app-layer.protocols.dtls.detection-ports.dp` to 12346).
- Fragmented ClientHello reassembly: the CH is only logged once the second
  fragment arrives (pcap_cnt 4), with the correct DTLS version and JA3 hash.
- ServerHello parsing with the JA3S fingerprint (pcap_cnt 5).
- The flow is reported as `dtls` and reaches the `established` state.
