## Purpose

`DATA` only applies the line buffer limit while the MIME parser is still in header state; body lines
are handed over in fragments of any length. A chunked message must behave the same, or an attachment
sitting on one long line silently loses everything past the first 4 KiB and is still reported
`CLOSED`. The same message goes out over `BDAT <n> LAST` (port 40014) and over `DATA` (port 40015),
so a divergence shows up as two different sizes for one payload.

## Notable contents

A base64 attachment on a single 8192-character line (6144 bytes decoded), an 8bit attachment that is
one 12288-byte line, and a 5000-byte `X-Long` header line that must still be capped - once per flow.

Ports 40016/40017 put a boundary-like string at offset 4096 of a logical body line; it must remain
attachment content (4108 bytes extracted). Ports 40018/40019 mix CRLF and bare LF in a plain
attachment; the exact extracted size is 6 bytes on both framings, with no stale extra byte.
Port 40020 splits a logical body line after exactly 4096 body octets; the next BDAT chunk starts
with `--ZZ--`, which remains mid-line content and allows the last-chunk `EVILMARK` to match.
