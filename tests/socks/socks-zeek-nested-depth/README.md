# Five greeting and CONNECT pairs pipelined in one stream

Zeek's analyzer depth case: 10 messages in 10 alternating segments, each pair
answered `05 00` with a bound address. This pins what a Suricata SOCKS5 parser
can and cannot do with that shape: **the first pair is parsed, the rest is not**
- once a CONNECT is granted, everything after the grant is tunnel data by
definition, so a second greeting is indistinguishable from bytes of whatever the
client tunnels. Zeek's analyzer has no handover to make, so counting it as 10
messages is right there and cannot be right here; the 300-message pipelining
case in `socks-zeek-maxcreds` and `socks-pipelined` is what exercises the
transaction cap, not this file.

`app_layer.error.socks.parser: 0` is the point: the bytes after the grant must
not be mistaken for SOCKS messages. `app_proto` is deliberately **not** pinned.
Today the unparsed remainder is handed to protocol detection and claimed by
dcerpc, because a SOCKS CONNECT header starts `05 00 ... 01 7f` and dcerpc's
`|05 00|` content pattern fires on port 1080 - a separate issue with its own
fix under review, and pinning it here would break this test when that lands.

- capture: `zeek/zeek` commit `d57e0fed9d4543749da41ac668a11fb8c34ac4f5`,
  `testing/btest/Traces/socks/socks-nested-depth.pcap`, used with attribution to
  the Zeek project; bytes verbatim, added upstream at `3abe45fac`, generator
  `zeek/zeek` commit `d57e0fed9d4543749da41ac668a11fb8c34ac4f5`, `testing/btest/Traces/socks/socks-nested-depth.pcap.py`
- content sha256: `cec398272da3213647dfbfed52b713e82c0eef1698b63d4befff945002d0e53e`


The generator script is not copied into this directory: it is upstream's, and the
trace here is upstream's bytes, so the citation above is the reproducer.

See `../../../LICENSE-THIRD-PARTY` for the licence these captures are
redistributed under and the manifest entry for this file.

Redmine: #4965
