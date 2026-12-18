A never-closed IAC SB runs into the discard byte stop. Where the
discard ends is a byte-stream position: the line carrying the first
line end past the stop is lost with the suboption and the command
lines behind it log. telnet-30 sends the bytes in one flight,
telnet-31 in small segments; the checks are identical, so a
different segmentation cannot hide or forge commands past the stop.
