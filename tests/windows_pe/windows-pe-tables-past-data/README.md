Tests import and export counts whose table lies past the data Suricata keeps
for a file. Both PEs are 200000 bytes and the default `response-body-limit`
(100 KiB) truncates them. `imports.exe` keeps its import table at file
offset 150000 and has no export directory; `exports.dll` keeps its export
directory there and has no import directory.

A count whose table was not seen is unknown: `num_imports`, `num_exports`
and DLL-name filters on it do not match, and EVE leaves the count out
instead of logging 0. The other count of each file is known to be 0 and
matches `num_imports 0` or `num_exports 0`. Header fields still match.
`gen_pcap.py` builds `input.pcap`.
