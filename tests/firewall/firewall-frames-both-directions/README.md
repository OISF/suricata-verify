# Description

Firewall mode with frame rules in both directions. This is the control for
`firewall-frames-null-sgh-toclient`: the toclient direction does have a sig
group here, so the NULL guard must not disable frame inspection - the
toclient rule still matches in a toclient frame.

https://redmine.openinfosecfoundation.org/issues/9115

# PCAP

Reuses the SSH session from `tests/ssh-newkeys`. Packet 9 holds the client
KEXINIT, packet 13 the server KEX_ECDH_REPLY.
