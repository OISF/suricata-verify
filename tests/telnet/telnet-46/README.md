telnet-46: a BINARY-mode password ends at a lone CR

The password arrives as `secret\r` at the end of its segment. The
CR is Enter: the line is complete there, so the success that
follows cannot be logged while the password is still held, and the
LF arriving at the head of the next segment is only the tail of
that terminator - it opens no empty line and leaks nothing.
