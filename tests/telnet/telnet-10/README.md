# telnet-10: CR NUL line ends, character mode

The same CR NUL line ends as telnet-09, in character mode: the server
WILLs ECHO, the client's keystrokes arrive one per segment (echoed), and
Enter is sent as CR NUL (RFC 854's bare CR; BSD telnet's character-mode
Enter).

The login and password lines complete the same as with CR LF: the exchange
is a success with `login: root` and the password is redacted. The commands
the client runs after the success line are separate transactions; the
server held WILL ECHO since before the login (a character mode shell that
echoes the commands), so the command lines are not redacted.
