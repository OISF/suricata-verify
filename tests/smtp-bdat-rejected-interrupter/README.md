## Purpose

A chunk delivered in full, then an interrupting command the server rejects, then `BDAT ... LAST`:
the rejection must not truncate the message, and the LAST that follows completes it with its
attachment extracted whole.

## Notable contents

`BDAT <n>` with the octets delivered, an `RSET x` the server rejects with a 501, then
`BDAT <n> LAST` with the rest of the octets.

The capture also covers pipelined reply ordering and transaction routing. Ports 40007-40009 and
40011 keep the old message intact after rejected interrupters; port 40010 accepts RSET and parses
the following DATA message on a new transaction; port 40012 accepts an unknown command, reports
`BDAT_LAST_MISSING` for the abandoned message, and parses the new envelope separately.
Port 40013 refuses `MAIL FROM` between two chunks in one flight; the `EVILMARK` in the
last chunk must still match through `file.data`. Port 40014 puts another refused command
before that refused MAIL. Ports 40016-40018 cover long and 40-byte-segment waiting
chunks with markers in the first and last segments. Port 40019 combines a refused
command, an accepted RSET, and a new message in one burst. Port 40020 adds a refused
MAIL, an accepted RSET, and a new message whose last chunk arrives after replies.
Port 40021 refuses MAIL and HELO and verifies that LAST closes the original Alice
attachment whole. Ports 40022-40024 preserve completed messages across a refused nested
MAIL rollback, including split replies and DATA. Ports 40025-40030 cover accepted EHLO/HELO
chains and check the new file, subject, attachment name, and sender. Accepted nested MAIL
inside a transaction is a documented limitation; its SV case is intentionally not included.
