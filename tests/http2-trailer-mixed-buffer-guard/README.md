Mixed header+trailer rules stay silent when no trailer section arrives

The request closes with DATA, so the trailer buffers exist but hold nothing.
Both rules fast-pattern on a header buffer and carry a trailer-buffer
condition that can never match. A correct engine waits for the trailer engine
and matches nothing; any "hook not reached yet, treat engine as passed"
shortcut in state-hooked rule dispatch alerts sid 11 and sid 15 on the packet
that closes the stream. Run in plain IDS mode so the firewall outcome cannot
shadow or mask the result.
