# Telnet password-only exchange

The server asks only for a password (no login prompt), as a device
with a line password does: a wrong password, a re-prompt, a right
password, then the device prompt.

Pins the eve records of the two password-only exchanges: no `login`
field is present (the password lines are never stored as the login
name), the first exchange is a failure, the second ends pending
(flow end). See craft.py.
