A suboption that never meets its IAC SE hides the rest of that
direction in the log, exactly as it hides it from the server, which
is still reading suboption parameters (RFC 855). Nothing is held:
the payload is consumed as it arrives. telnet-30 sends the bytes in
one flight, telnet-31 in small segments; the checks are identical,
so segmentation cannot turn discarded payload into commands or hide
what the server runs. telnet-32 and telnet-33 pin the other half: a
closed over-cap suboption logs the command behind its terminator in
every delivery.
