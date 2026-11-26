# Telnet exchange without a recognised success line

A "login: " exchange on a device that prints no "Last login:" line
(BusyBox-style "# " prompt): the parser never sees a success line,
so the exchange stays pending until the flow ends. The client then
runs shell commands and answers an in-session "Password: " prompt.

Pins that the exchange lines stop at the password: the request is
the login and the redacted password only, the response stops at the
password prompt, and none of the session content (commands, output,
the in-session password) is captured. See craft.py.
