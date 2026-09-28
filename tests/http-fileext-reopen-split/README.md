# Description

`fileext`, `file.name` and `file.magic` rules must be reopened for a later
file of the same transaction: the rules alert on `b.bin` and `c.bin`, but
not on the first file, so the state they close out on `a.txt` must not
keep them from running again.

A multipart POST to /up carries `a.txt`, `b.bin` and `c.bin`; the request
headers and each part are sent in their own acked segment, so each file is
inspected in a pass of its own. Sending the exact same bytes in a single
segment alerts on all of them (see `http-fileext-reopen-joined`), which is
what makes the miss depend on packetization.

`file.data` and `filesize` are the controls: they already alerted in both
layouts. `fileext:"txt"` checks the first file still matches exactly once,
`fileext:"zip"` that a reopen does not invent a match.

Pcap crafted by `writepcap.py` (run it as `python3 writepcap.py split`);
only this layout's pcap belongs in this directory.

https://redmine.openinfosecfoundation.org/issues/9088
