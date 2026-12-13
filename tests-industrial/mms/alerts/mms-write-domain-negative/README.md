# Description

Negative regression case for the critical MMS Write domain rule.

The request writes to `LD_AUX` and `LD_TEST`, plus a VMD-specific item. It
contains no `LD1` item, so SID `9000003` must stay silent. `startswith` /
`endswith` on `LD1` must not match `LD_AUX` or `LD_TEST`.

# PCAP

The original fixture was `write_10_multi_variable_noncritical_domain_success_response.pcap`
from `tools/generate_mms_write_pcaps.py`. Its frame 10 carried a bare MMS
Initiate response. The current capture uses the TCP payload of frame 10 from
[`mms-expect-gva-basic`](../../protocol-parsing/mms-expect-gva-basic/README.md)
to complete session establishment. TCP sequence and acknowledgment numbers
and checksums were adjusted. The Write request and response payloads in
frames 12 and 13 are unchanged.

# Checks

- No alert is generated for `sid:9000003`.
- The request is a three-item Write: `LD_AUX`, VMD `GlobalWrite`, `LD_TEST`.

# Run

From the Suricata source tree:

```bash
../suricata-verify/run.py --testdir ../suricata-verify/tests-industrial \
  mms-write-domain-negative --exact --debug-failed
```
