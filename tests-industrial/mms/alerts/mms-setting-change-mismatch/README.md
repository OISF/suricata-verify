# Description

Count-mismatch Write must not match the setting-change SID.

The request has `write_item_count_mismatch=true`. SID `9000012` must stay silent.

# PCAP

The original fixture was `write_11_count_mismatch.pcap`
from `tools/generate_mms_write_pcaps.py`. Its frame 10 carried a bare MMS
Initiate response. The current capture uses the TCP payload of frame 10 from
[`mms-expect-gva-basic`](../../protocol-parsing/mms-expect-gva-basic/README.md)
to complete session establishment. TCP sequence and acknowledgment numbers
and checksums were adjusted. The Write request and response payloads in
frames 12 and 13 are unchanged.

# Run

From the Suricata source tree:

```bash
../suricata-verify/run.py --testdir ../suricata-verify/tests-industrial \
  mms-setting-change-mismatch --exact --debug-failed
```
