# smb1-frame-mix

POC tx-child frame model: SMB1 PDU frames owned by the transaction they
belong to. Frame detection runs in the transaction pass; a rule mixing
regular keywords with `frame:` keywords is evaluated in the tx pass, the
frame part at the point the regular part fully matches.

- sid 1: frame-only rule (frame:smb1.pdu)
- sid 2: mixed rule (smb_named_pipe + frame:smb1.pdu)
- sid 3: frame-only rule, response direction

Negative tests pin the tx-scoped matching: the regular part and the frame
part must match on the *same* transaction, and the frame part only sees the
frames owned by that transaction.

- sid 100: negative, value mismatch (keyword tx != frame's tx)

A rule mixing a keyword with the non-tx-owned `hdr` frame type does not load
at all (it can never alert); that rejection is pinned by `frame-mix-legacy-reject`.
