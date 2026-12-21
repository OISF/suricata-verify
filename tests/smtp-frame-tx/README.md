SMTP command line frames, with their transactions
=================================================

Two SMTP sessions, crafted by `gen_pcap.py`. Session 1 (client port 40000) sends
EHLO, then two complete messages (each MAIL, RCPT, DATA and a body), then QUIT;
each command arrives in its own segment. Session 2 (client port 40001) is a single
message whose end-of-data dot shares a segment with QUIT, which is what
PIPELINING allows.

The parser starts a `command_line` frame while it reads the line and only
determines the command once the line is complete, so the frame is cut in the flow
container and then moved to the transaction the command parser settled on. That
gives three shapes, and the test pins all three:

- the command lines of a message, on that message's transaction: four on tx 0 of
  session 1 and three on tx 1, five on the single transaction of session 2.
- a command line that gets no transaction: the first QUIT, sent after the last
  transaction was finished, so `frame.tx_id: null`.
- a command line that lands on a transaction which is already complete: the
  pipelined QUIT of session 2, read in the same segment as the end-of-data dot,
  while that transaction has not been freed yet - so it goes to tx 0 with
  `frame.complete: true`.

The frame part of a mixed rule only sees the transaction's own frames, which is
what the keyword and frame pairs show here:

- sid 10 and 11 pair each message's envelope with its own `RCPT TO` and `DATA`
  command line; both give zero alerts against a build with only
  `app-layer-smtp.c` reverted, where the transaction owned no command line frame.
- sid 16 pairs erin's envelope with the pipelined QUIT line.
- sid 12, 13 and 15 combine a keyword and a frame from different transactions:
  0 alerts.
- sid 14 is a pure frame rule over QUIT, and alerts on both shapes - a rule with
  only a frame keyword is not narrowed by the migration.

One frame per command line
--------------------------

`SMTPGetLine()` closes the frame it started as soon as it finds the line ending,
so an open-frame lookup in the command parser misses it. It used to cut a second
frame over the same bytes - one without the line ending, and it was that copy
that went to the transaction, while the first stayed unattributed, so every frame
rule over a command line alerted twice. The command parser now carries the frame
by id instead, so there is one frame per line, covering the line including its
ending, and it is the transaction's. `tests/from_base64-04` is the pre-existing
test that pinned both copies by their payloads; it now pins the remaining one per
version.

Frame counts are the arithmetic: 13 `command_line` frames (4 + 3 in session 1, 5
in session 2, one of them unattributed), 3 `data`, 20 `response_line` and 4
generic `stream` frames, 40 events in all.
