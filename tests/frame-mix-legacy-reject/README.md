frame-mix-legacy-reject
=======================

A rule that mixes app-layer keywords with a `frame:` buffer the parser
does not yet create in the transaction (here `smb1.hdr`, `smb2.hdr` and
`http1.stream`) can never alert: the frame part is only evaluated against
the frames owned by the tx. Such rules fail to load, as mixing did on
main, rather than load into a rule that never matches.

Once a parser's frames move into the transaction, its buffer joins the
tx-child list and mixed rules on it load and work (see smb1-frame-mix,
http-frame-mix).
