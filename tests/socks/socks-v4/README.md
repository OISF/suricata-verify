# SOCKS v4 must not be read as SOCKS5

The parser implements SOCKS5 only. This capture is SOCKS v4 (`04 01 ...`
granted with `00 5a`) on port 1080: it must produce no SOCKS records and no
parser error, and detection must move on.

- capture: `zeek/zeek` commit `d57e0fed9d4543749da41ac668a11fb8c34ac4f5`, `testing/btest/Traces/tunnels/socks.pcap`, used with attribution to the Zeek project
- bytes verbatim, no transform applied
- content sha256: `bf0467585e6bcecb8f18916d4109fcd226d44bb23fd68e502d73c5c1b546824c`

See `../../../LICENSE-THIRD-PARTY` for the licence these captures are
redistributed under and the manifest entry for this file.

Redmine: #4965
