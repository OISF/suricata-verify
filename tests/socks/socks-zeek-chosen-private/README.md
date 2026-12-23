# private-range method selected, RFC 1929 bytes follow

The greeting offers no authentication, a method in the IANA assigned range and
username/password, and the server picks 0xFE, a byte from the range RFC 1928
reserves for private methods. What follows is an RFC 1929 block, but a private
method can carry anything a vendor puts there, so the parser must not guess at
it: one record, no credentials logged, and no decoder error. curl selects 0x02
for username/password, not 0xFE.

- capture: `zeek/zeek` commit `d57e0fed9d4543749da41ac668a11fb8c34ac4f5`, `testing/btest/Traces/socks-auth-chosen-fe.pcap`, used with attribution to the Zeek project
- variant built locally by `../zeek-craft_socks.py` `--patch-chosen fe`; payload bytes unchanged
- content sha256: `63c9cf0a03e4bb24e95c4b15b96c04ee67e497b01c5661a1d59f1c9f4a121bec`



See `../../../LICENSE-THIRD-PARTY` for the licence these captures are
redistributed under and the manifest entry for this file.

Redmine: #4965
