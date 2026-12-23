# IANA-range method selected, subnegotiation bytes follow

The greeting offers no authentication, a method in the IANA assigned range and
username/password, and the server selects 0x03. RFC 1928 leaves 0x03-0x7F to
IANA and no published RFC assigns it, so what follows cannot be assumed to be
RFC 1929: exactly one record, no made-up credential record, and no decoder
error, because a real stack does produce this traffic.
- capture: `zeek/zeek` commit `d57e0fed9d4543749da41ac668a11fb8c34ac4f5`, `testing/btest/Traces/socks-auth-chosen-03.pcap`, used with attribution to the Zeek project
- variant built locally by `../zeek-craft_socks.py` `--patch-chosen 03`; payload bytes unchanged
- content sha256: `3a71d1e33245b85eeaf36efb329bca4bb795625dfcffbb526bc7670d71da5a45`



See `../../../LICENSE-THIRD-PARTY` for the licence these captures are
redistributed under and the manifest entry for this file.

Redmine: #4965
