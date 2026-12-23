A closed suboption past the option cap: the server reads the
suboption until its IAC SE (RFC 855), runs nothing from the payload,
and runs the line behind the terminator first. The log follows the
server: the payload stays out and `cat /etc/shadow` is the command
after the close, in one flight here and in small segments in
telnet-33.
