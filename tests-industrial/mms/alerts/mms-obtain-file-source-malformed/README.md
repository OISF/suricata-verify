# Description

The ObtainFile request in frame 12 (invoke ID `203`) contains the source path
`UPLOAD/report.bin` but omits the required destination path. Suricata must
report one ObtainFile request for this ID. Neither path rule (SID `9000007`
or `9000008`) should alert.

# PCAP

The original fixture came from `python3 -m tools.generate_mms_file_transfer_pcaps`
and was copied from
`/home/work/suricata-8.0.4-study/pcap/generated_mms_file_transfer/iec61850_mms_file_upload_malformed.pcap`.

The revised `input.pcap` keeps the malformed request unchanged. Only two
server frames and their TCP checksums changed.

- Frame 10 advertises ObtainFile in `servicesSupportedCalled` (bit 46).
- Frame 14 rejects the incomplete request with an MMS RejectPDU carrying
  `originalInvokeID = 203` and `confirmed-requestPDU = invalid-argument (4)`.

All 19 frames retain their original lengths and timestamps.

# Run

From the Suricata source tree:

```bash
../suricata-verify/run.py --testdir ../suricata-verify/tests-industrial \
  mms-obtain-file-source-malformed --exact --debug-failed
```
