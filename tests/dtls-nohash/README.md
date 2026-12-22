DTLS fingerprints under --disable-hashing.

The option turns off the MD5/SHA256 hashing the fingerprint features
are made of, and the TLS decoder honours it; DTLS does too: the JA3
string (not a hash) is logged, the JA3 hash and the JA4 are not
computed and stay out of the event.
