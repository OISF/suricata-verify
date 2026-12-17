# Telnet unlisted password prompt

The server asks only for a password, with a prompt the parser does
not list ("Enter password: "). A client line that arrives before a
recognized prompt is a login candidate, promoted to the login only
when the server's next prompt is a password prompt - so the password
lines are never stored as the login name.

Pins the two exchanges of the capture: no `login` field present,
one failure and one pending (flow end), and the redaction of the
candidate lines in the request lines (`password_redacted`, the
`******` marker, count-0 on the password strings). See craft.py.
