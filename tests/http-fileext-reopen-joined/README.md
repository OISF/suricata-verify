# Description

Control for `http-fileext-reopen-split`: the exact same multipart POST to
/up carrying `a.txt`, `b.bin` and `c.bin` (same bytes, same Content-Length),
but with the headers and all three parts in a single segment, so all files
are inspected in the same pass.

All the rules alert once here even without the fix, which is what makes the
miss in the split layout depend on packetization.

Pcap crafted by `writepcap.py` (run it as `python3 writepcap.py joined`);
only this layout's pcap belongs in this directory.

https://redmine.openinfosecfoundation.org/issues/9088
