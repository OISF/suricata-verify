telnet-48: the swallow after a lone CR counts as consumed

Five flows, same login, different segmentations: a segment that
opens with the LF or NUL closing a previous lone-CR line end and
closes inside a control sequence must not have its bytes counted
twice. The command logs whole (`cat /etc/shadow`, not a doubled
tail) in the split IAC cases, and the split control failure
marker still fails the login.
