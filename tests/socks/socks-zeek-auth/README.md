# SOCKS5 username/password tunnel to SSH (real traffic)

Full handshake from a live capture: the greeting offers no authentication,
GSSAPI and username/password, the server picks 2, the client runs the RFC 1929
subnegotiation and then connects to 192.168.0.2:22. The tunnel carries no
payload, so the flow stays SOCKS.

- capture: `zeek/zeek` commit `d57e0fed9d4543749da41ac668a11fb8c34ac4f5`, `testing/btest/Traces/socks-auth.pcap`, used with attribution to the Zeek project
- bytes verbatim, no transform applied
- content sha256: `6334b55d92a37a74b33af0ad3a92d9771fcc56b2046a157ab756bd4efe664ab2`



See `../../../LICENSE-THIRD-PARTY` for the licence these captures are
redistributed under and the manifest entry for this file.

Redmine: #4965
