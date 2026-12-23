telnet-47: a su prompt is not a re-login

BusyBox prints no `Last login:`; the session lines run out the
result window and the record stays pending. After the client typed
commands, a `login: ` with no line end behind it is `su` asking
for a name, not a re-login: it must not re-arm the exchange, so
the next name does not complete root's login as a failure. The
record stays pending, as the docs promise.
