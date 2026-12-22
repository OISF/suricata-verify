DTLS handshake reassembly: type decoy against a whole message.

A certificate-typed one byte fragment opens the hello's message
number and length, holding the hello's own first byte; the ClientHello
then arrives whole. A message is logged under the type of the
fragment that completes it and the disagreement across a number and
length raises dtls.conflicting_retransmission, so the hello is
delivered as a hello - SNI and rules intact - and the attempt to
retype it is visible.
