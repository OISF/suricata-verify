## Purpose

The chunk stops half way through the attachment and the stream ends. The file must be reported
TRUNCATED, not CLOSED: the same cut delivered over `DATA` truncates the stored file.

## Notable contents

`BDAT <n> LAST` with only half the octets sent, no `QUIT`, FIN from the client.
Ports 40004 and 40005 cover a zero-length non-final chunk after a completed chunk:
EOF reports `BDAT_LAST_MISSING`, while a following `BDAT ... LAST` completes without
an incomplete-chunk or missing-LAST anomaly.
