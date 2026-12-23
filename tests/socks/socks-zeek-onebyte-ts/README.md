# Greeting, CONNECT and one tunnel byte in a single write

The mirror: the client pipelines 25 bytes, the server answers with only its
12-byte selection and grant. Protocol detection is requested with nothing
probeable in either direction, which leaves the flow `failed` with
`app_proto_orig: socks`; both transactions are still logged and the parser
reports no error. Pinned as the engine behaves, not as one might wish.

- capture: `zeek/zeek` commit `d57e0fed9d4543749da41ac668a11fb8c34ac4f5`, `testing/btest/Traces/socks-tunnel-onebyte-ts.pcap`, used with attribution to the Zeek project
- variant built locally by `../zeek-craft_socks.py` `--case onebyte-ts`; payload bytes unchanged
- content sha256: `e608cd2af95620e5182d22720144b16d05b1fc6681d73ff2111687b34d9987b3`



See `../../../LICENSE-THIRD-PARTY` for the licence these captures are
redistributed under and the manifest entry for this file.

Redmine: #4965
