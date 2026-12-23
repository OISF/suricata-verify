# SSH version exchange over a domain CONNECT, many segments

The tunnel carries an SSH stream cut into 54 segments. The handover must not
depend on how the version exchange is split.



- capture: `zeek/zeek` commit `d57e0fed9d4543749da41ac668a11fb8c34ac4f5`, `testing/btest/Traces/socks-domain-ssh-manyseg.pcap`, used with attribution to the Zeek project
- variant built locally by `../zeek-craft_socks.py` `--embed-tunnel ssh`; payload bytes unchanged
- content sha256: `05cec904d2f320c6416c5c7162a11ead1eaf9c26a297fc385b6c1989c9e08a96`



See `../../../LICENSE-THIRD-PARTY` for the licence these captures are
redistributed under and the manifest entry for this file.

Redmine: #4965
