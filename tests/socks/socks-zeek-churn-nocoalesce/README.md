# Churn without a coalesced grant

Same split greeting, same CONNECT cut 6 bytes then 15, same 32-byte hole
filled eight chunks late, but the grant owns its own 12-byte segment. This is
the control for `socks-zeek-churn`: the
`APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS` anomaly that fires there does not
fire here, so it tracks the coalesced grant-plus-tunnel shape and not stream
reassembly. Both transactions are logged and the tunnel hands over to TLS.

- capture: `zeek/zeek` commit `d57e0fed9d4543749da41ac668a11fb8c34ac4f5`, `testing/btest/Traces/socks-tls-churn-nocoalesce.pcap`, used with attribution to the Zeek project
- variant built locally by `../zeek-craft_socks.py` `--case churn 32 6 8 0`; payload bytes unchanged
- content sha256: `5c15f492305de3eace53234dd14a3c8014ec8881c5296b25db262d0ec361408e`



See `../../../LICENSE-THIRD-PARTY` for the licence these captures are
redistributed under and the manifest entry for this file.

Redmine: #4965
