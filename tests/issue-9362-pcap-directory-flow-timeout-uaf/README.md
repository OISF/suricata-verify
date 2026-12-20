# Description

Test that reading a directory of captures does not write alert counts
through a freed per-file capture object when the end-of-capture flow timeout
pass alerts.

Packets read from a capture file carry a pointer to the file's
`PcapFileFileVars` in `pcap_v.pfv`. That pointer is not cleared when the
packet is returned to the pool. Directory mode frees the per-file object as
soon as the file is done, but flow timeout pseudo packets come from the same
packet pool and do not set a new pointer. When one of those pseudo packets
alerts, the capture alert hook uses the stale pointer and updates an alert
count in freed memory (`PcapFileAddAlertCount()` in
`src/source-pcap-file-helper.c`). An AddressSanitizer build reports a
heap-use-after-free write and exits non-zero, so the test fails.

The single-file path (`-r <pcap>`) takes a different cleanup path and does
not reach the defect, so the capture is kept in `pcaps/` and that directory
is passed to `-r`. The single runmode is required because its flow timeout
pass uses packets from the reader's pool.

# Rules

`sid:9100101` matches `SVTESTMARKER9362` and `sid:9100102` matches `GET`.
Both match once per flow.

# PCAP

`pcaps/input.pcap` contains 8 synthetic TCP flows from 10.1.0.1 to
10.1.0.2:80. Each flow is a SYN, a SYN/ACK and one client data segment
carrying `GET /SVTESTMARKER9362 HTTP/1.0`, and none is closed. All 16 alerts
carry `pkt_src: stream (flow timeout)`. The capture was written by `gen.py`.

# Ticket

https://redmine.openinfosecfoundation.org/issues/9362
