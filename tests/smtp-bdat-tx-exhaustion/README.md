## Purpose

260 chunk cycles - just over the default `max-tx` of 256 - where the server rejects each
non-LAST `BDAT`, then one complete chunked message with an attachment. Before the fix each
rejected chunk left a transaction with only its request side complete; after 256 of them no new
transaction could be created and SMTP parsing stopped for the flow, so the final message and its
attachment were never inspected. Every rejected chunk now closes its transaction in both
directions, so all 260 cycles are logged and the final attachment is extracted and matched.

## Notable contents

260 cycles of MAIL/RCPT, `BDAT <n>` with its octets and a 554 rejection, then a complete
`BDAT <n> LAST` message whose attachment `probe235.bin` carries `PROBE235MARKER` for the
`file.data` rule in `test.rules`.
