Tests that the import count and import list are logged correctly when the
only `exec.windows` rule filters on header fields. The first rule to inspect a
file parses its section, import and export tables along with the headers and
caches them, so the EVE loggers report the counts even after the file's
buffer has moved past the headers.

`small.exe` imports two DLLs; `big.exe` imports four and is padded to 50000
bytes, which is enough for its buffer to no longer start at offset 0 when the
fileinfo event is logged. `exports.dll` exports five functions.
`gen_pcap.py` builds `input.pcap`.
