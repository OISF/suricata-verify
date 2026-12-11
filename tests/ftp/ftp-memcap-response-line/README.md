Checks that a response line is measured against the FTP memcap before it is
charged to ftp.memuse.

The server answers USER with a line of about 3000 bytes while the memcap is
2048, so that one reply is refused: ftp.memcap counts the hit, the USER
transaction is logged without a completion code or reply, and ftp.memuse ends
at 0. The replies to PASS and QUIT fit and are stored, which keeps the cost of
the refusal to the single line that caused it.

Issue: 8880
