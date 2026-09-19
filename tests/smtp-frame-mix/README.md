# smtp-frame-mix

POC tx-child frame model: SMTP `data` (message body) and `response_line`
frames owned by the transaction they belong to. Frame detection runs in
the transaction pass; a rule mixing regular keywords with `frame:`
keywords is evaluated in the tx pass, the frame part at the point the
regular part fully matches. `command_line` frames stay in the legacy flow
frame container (the owning tx is not known when the line starts, before
the transaction is created).

The pcap is the full mail transaction from the bug-3616-smtp test
(EHLO, AUTH LOGIN, MAIL FROM, RCPT TO, DATA body, replies).

- sid 1: mixed rule, same direction (toserver): `smtp.mail_from` +
  `frame:smtp.data` — the envelope keyword and the body frame must belong
  to the same tx
- sid 2: frame-only rule on a `response_line` frame (the 235 AUTH reply)
- sid 3: frame-only rule on the `data` frame — expected 2 alerts: the mail
  body contains `Content-Type` in more than one place, and the frame content
  engine alerts once per scan visit containing a new occurrence (the same
  semantics the legacy frame pass has on this flow).

Negative tests pin the tx-scoped matching:

- sid 4: negative, value mismatch — "250 Accepted" exists in a
  `response_line` frame of the same tx, but the rule targets the `data`
  frame, which does not contain it
- sid 5: negative, frame type mismatch — "Content-Type" exists in the
  `data` frame (tx-child), but the rule targets `command_line` frames
  (legacy container), which the tx-pass frame part never sees

Notes:

- Mixed rules in SMTP are same-direction (toserver) only: the SMTP
  keywords (`smtp.mail_from`, ...) are registered with TOSERVER MPM
  engines, so the rule is only a candidate in the toserver direction.
  Cross-direction mixing (request keyword + response frame) is a POC
  limitation, as for the other protocols.
- Frame content matching alerts once per scan visit containing a new
  occurrence: the tx containers pin the frame data (left edge), each visit
  scans the bytes added since the last one, so a frame containing the
  content in several places alerts several times - the same semantics the
  legacy frame pass has on this flow.
