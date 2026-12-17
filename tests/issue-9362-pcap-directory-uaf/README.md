# Description

Regression test for a use-after-free write in the pcap file capture hook
when Suricata reads a directory of captures.

`PacketReinit()` in `src/packet.c` does not clear the capture union, so a
packet recycled from the pool still carries the `pcap_v.pfv` pointer stored
by its previous use. In pcap directory mode (`-r <directory>`) the
`PcapFileFileVars` of a file is freed as soon as that file is done
(`CleanupPcapFileFileVars()` from `PcapDirectoryDispatchForTimeRange()`).
The pseudo packets created by the end-of-capture flow timeout pass come from
the same pool and never set a new pointer, so when one of them alerts
`PcapCaptureOnPacketWithAlerts()` passes the dangling pointer to
`PcapFileAddAlertCount()` in `src/source-pcap-file-helper.c`, an atomic add
into freed heap.

The single-file path (`-r <pcap>`) cleans up differently and does not reach
the defect, so the capture is placed in `pcaps/` and that directory is what
`-r` receives (`pcap: pcaps`). `--runmode single` is required as well: there
the flow timeout pass takes its packets from the pool the reader used, so
they are packets that carried a file pointer. In the default autofp runmode
the workers have their own pools and this capture does not reach the defect.

Before the fix an AddressSanitizer build aborts with a heap-use-after-free
(WRITE of size 8 in `PcapFileAddAlertCount`, reached from
`FlowWorkerFlowTimeout`), so Suricata exits non-zero and the test fails. On
a fixed build Suricata exits cleanly and the alerts below are logged.

# Rules

`sid:9100001` matches the `SVTESTMARKER9362` string in the request and
`sid:9100004` matches `GET`. Both match once per flow.

# PCAP

`pcaps/input.pcap` contains no real
traffic: 25 synthetic TCP flows from 10.1.0.1 to 10.1.0.2:80. Each flow is a
SYN, a SYN/ACK and one client data segment carrying
`GET /SVTESTMARKER9362 HTTP/1.0`, and is left open. The data is never
acknowledged and no flow is closed, so every flow is still open when the
capture ends and its data is inspected by the flow timeout pass. All 50
alerts carry `pkt_src: stream (flow timeout)`.

# Ticket

https://redmine.openinfosecfoundation.org/issues/9362
