# Method selection, grant and tunnel data in one server segment

The server's 2-byte method selection, the 10-byte CONNECT grant and the first
200 bytes of the TLS handshake are coalesced into one 212-byte segment. The
grant must be consumed as a reply and what follows it must be left for TLS.
The CONNECT is split across earlier client segments, so the reply for a
partially buffered request has to be held rather than misread.

- capture: `zeek/zeek` commit `d57e0fed9d4543749da41ac668a11fb8c34ac4f5`, `testing/btest/Traces/socks-tls-handover-tc.pcap`, used with attribution to the Zeek project
- variant built locally by `../zeek-craft_socks.py` `--case handover-tc 200`; payload bytes unchanged
- content sha256: `e6808d2426f419804aee8bb31698195bd206e675fa210d04a1486e74c63304b3`



See `../../../LICENSE-THIRD-PARTY` for the licence these captures are
redistributed under and the manifest entry for this file.

Redmine: #4965
