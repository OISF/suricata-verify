# SOCKS5 detected on a configured port

Identical traffic to `socks-zeek-auth` with the proxy on 10080 instead of
1080, to pin that `detection-ports` reaches a non-default port. SOCKS is
detected on its configured ports only, so a proxy elsewhere needs the
configuration; see the case list in `../socks-zeek-auth/README.md`.

- capture: `zeek/zeek` commit `d57e0fed9d4543749da41ac668a11fb8c34ac4f5`, `testing/btest/Traces/socks-auth-10080.pcap`, used with attribution to the Zeek project
- bytes verbatim, no transform applied
- content sha256: `eb47993fd4cafc3f28914fb0de9745c2abf98867e666de177241424aacb70a88`

See `../../../LICENSE-THIRD-PARTY` for the licence these captures are
redistributed under and the manifest entry for this file.

Redmine: #4965
