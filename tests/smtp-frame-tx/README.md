Description
===========
Test that the SMTP command line frames are owned by the transaction of the
command they carry, and that a rule can then combine an envelope keyword with a
frame keyword over them (Redmine #5640).

SMTP cuts three frame types: `smtp.command_line` for a command line from the
client, `smtp.response_line` for a reply line and `smtp.data` for the body of a
`DATA` transfer. The last two are already children of the transaction; this test
is about the first, which is the frame-first case of this parser: a line frame is
started as soon as the parser begins reading a line (so a line spread over
several packets keeps one frame), and only after the line is complete does the
parser know which command it carries and whether that opens a new transaction.
The frame is therefore cut in the flow container and moved to the transaction
once the command is parsed.

The capture is a two-message session, EHLO then two envelopes:

* tx 0: EHLO, MAIL FROM alice, RCPT TO bob, DATA and the body,
* tx 1: MAIL FROM carol, RCPT TO dave, DATA and the body.

That shape checks four things:

* the command lines of each message are owned by that message's transaction (4
  and 3 of them), while the `QUIT` line ends up owned by none,
* a mixed rule - `smtp.mail_from` for the envelope plus `frame:smtp.command_line`
  for a command line - can only match if the two halves name the same
  transaction. Before this change those rules could not match at all: the frame
  part ran in the transaction pass, over a transaction that owned no command line
  frame. Two negative controls pair one message's keyword with the other
  message's frame.
* a `QUIT` command line gets no transaction: SMTP reuses the current one for a
  command that does not open a new envelope, and by `QUIT` the current one is
  finished. Those frames stay in the flow container, and a frame-only rule still
  sees them through the frame pass - that is what sid 14 pins, and it is why
  moving the type to the transaction container costs nothing for rules that only
  look at frames.
* SMTP has cut two frames per command line for as long as it has had frames: one
  when the line is read and one when the command is parsed, the first including
  the line's delimiter and the second not. This test does not change that; it
  pins the counts so a fix for it shows up as a deliberate change. The
  transaction always gets the second one.

The capture is written by `gen_pcap.py` (scapy).
