# IPv6 CONNECT whose reply also binds an IPv6 address

Greeting with no authentication, then a CONNECT to
`[1111:2222:3333:4444:5555:6666:7777:8888]:80` in its own 22-byte segment. The
reply carries `ATYP 4` as well, so the parser has to step over 16 bound-address
bytes before the port: getting that length wrong desynchronises the stream on
the very last message of the handshake. Nothing follows the grant, so protocol
detection is asked to change with nothing probeable in either direction and the
flow ends `failed` with `app_proto_orig: socks`.

The Zeek corpus has this file as `socks/socks5-ipv6.pcap`, with its scapy
generator alongside it; `socks-zeek-ipv6-tls` is the same address family
carrying a TLS tunnel, which upstream does not have.

- capture: `zeek/zeek` commit `d57e0fed9d4543749da41ac668a11fb8c34ac4f5`,
  `testing/btest/Traces/socks/socks5-ipv6.pcap`, used with attribution to the
  Zeek project; bytes verbatim, added upstream at `046a95829`, generator
  `zeek/zeek` commit `d57e0fed9d4543749da41ac668a11fb8c34ac4f5`, `testing/btest/Traces/socks/socks5-ipv6.pcap.py`
- content sha256: `5db0db32f6d6bb5a4bfa65cf6a578e4727745c4db3eab4f20e6df15e15a41e3f`


The generator script is not copied into this directory: it is upstream's, and the
trace here is upstream's bytes, so the citation above is the reproducer.

See `../../../LICENSE-THIRD-PARTY` for the licence these captures are
redistributed under and the manifest entry for this file.

Redmine: #4965
