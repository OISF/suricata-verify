# DTLS fragments keep their first fragment's type (RFC 6347 4.2.2)

The first fragment typed `certificate`, the rest of the ClientHello's
bytes typed as a hello. The message is known by the type that begins
it - the same choice the endpoints make when they assemble the
message (an OpenSSL server alerts "unexpected message" at this
sequence, it never assembles a hello from a certificate fragment):
the event logs a `certificate` and the hello rule does not fire. The
type disagreement still raises `conflicting_retransmission`, and the
reassembled body stays available to raw-buffer keywords. The other
half of this behaviour is `dtls-type-decoy`: a whole message at the
same number and length is judged by its own bytes and delivered as
the hello it is, flagged the same way.
