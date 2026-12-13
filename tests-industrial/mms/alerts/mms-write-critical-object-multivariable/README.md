# Description

Positive regression case for a critical MMS Write object inside a multi-variable request.

The request contains a non-sensitive VMD-specific write and the sensitive
domain-specific `LD1/CSWI1$Oper` write in the same transaction. The rule must
still alert on the critical object.

# PCAP

The original fixture was `write_08_multi_variable_critical_object_success_response.pcap`
from `tools/generate_mms_write_pcaps.py`. Its frame 10 carried a bare MMS
Initiate response. The current capture uses the TCP payload of frame 10 from
[`mms-expect-gva-basic`](../../protocol-parsing/mms-expect-gva-basic/README.md)
to complete session establishment. TCP sequence and acknowledgment numbers
and checksums were adjusted. The Write request and response payloads in
frames 12 and 13 are unchanged.

# Checks

- One alert is generated for `sid:9000001`.
- The request contains two Write items.
- One item is the VMD-specific `GlobalWrite`; the other is
  `LD1/CSWI1$Oper`.

# Run

From the Suricata source tree:

```bash
../suricata-verify/run.py --testdir ../suricata-verify/tests-industrial \
  mms-write-critical-object-multivariable --exact --debug-failed
```
