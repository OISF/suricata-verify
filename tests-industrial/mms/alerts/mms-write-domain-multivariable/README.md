# Description

Boundary regression case for a multi-variable MMS Write request.

The rule alerts for a Write to logical domain `LD1`, while the EVE checks prove
that the same request also contains a VMD-specific item. This protects the
multi-buffer domain matcher from regressing when a Write combines object-name
scopes.

# PCAP

The original fixture was `write_03_multi_variable_struct_partial_failure.pcap`
from `tools/generate_mms_write_pcaps.py`. Its frame 10 carried a bare MMS
Initiate response. The current capture uses the TCP payload of frame 10 from
[`mms-expect-gva-basic`](../../protocol-parsing/mms-expect-gva-basic/README.md)
to complete session establishment. TCP sequence and acknowledgment numbers
and checksums were adjusted. The Write request and response payloads in
frames 12 and 13 are unchanged.

# Checks

- The domain rule (SID `9000003`) alerts once on `LD1`.
- The critical-object rule (SID `9000001`) and single-scalar setting rule (SID `9000012`) each produce zero alerts.
- The request has invoke ID 2 and two Write items, first the domain-specific `LD1/XCBR1$CO$Pos`, then the VMD-specific `GlobalWrite`.

# Run

From the Suricata source tree:

```bash
../suricata-verify/run.py --testdir ../suricata-verify/tests-industrial \
  mms-write-domain-multivariable --exact --debug-failed
```
