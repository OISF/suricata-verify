telnet-49: frames behind a split line terminator

The same session twice: whole lines (port 40001) and with the CR
and LF of three lines in different segments (40002). A data
frame ends at its own message: `cat x` plus terminator, seven
bytes, and a rule anchored with `endswith` at that content
matches in both deliveries - where the client cuts is not a
way to step around a frame rule.
