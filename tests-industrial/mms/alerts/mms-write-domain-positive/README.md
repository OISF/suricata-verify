# Description

One MMS Write to `LD1/CSWI1$Oper` exercises both the domain and object matchers in the local test rules.

# PCAP

The original fixture was `write_02_domain_boolean_success_response.pcap`
from `tools/generate_mms_write_pcaps.py`. Its frame 10 carried a bare MMS
Initiate response. The current capture uses the TCP payload of frame 10 from
[`mms-expect-gva-basic`](../../protocol-parsing/mms-expect-gva-basic/README.md)
to complete session establishment. TCP sequence and acknowledgment numbers
and checksums were adjusted. The Write request and response payloads in
frames 12 and 13 are unchanged.

# Checks

- The domain rule (SID `9000003`) and object rule (SID `9000001`) each alert once.
- The Write request has invoke ID 1 and a single domain-specific item `LD1/CSWI1$Oper` with boolean value `true`.

# Run

From the Suricata source tree:

```bash
../suricata-verify/run.py --testdir ../suricata-verify/tests-industrial \
  mms-write-domain-positive --exact --debug-failed
```
