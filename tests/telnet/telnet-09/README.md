# telnet-09: CR NUL line ends

The client ends its lines with CR NUL instead of CR LF: RFC 854 sends a bare
carriage return as CR NUL, and BSD telnet sends Enter that way in character
mode.

The login and password lines complete the same as with CR LF: the exchange is
a success with `login: root` and the password is redacted. The commands the
client runs after the success line are separate transactions, and the
server's ECHO was held since before the login (character mode), so the
command lines are not redacted.
