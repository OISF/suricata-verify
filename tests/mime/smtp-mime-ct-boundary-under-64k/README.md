# Description

A multipart Content-Type folded over padding parameters, with `boundary=`
at about 60 KiB of the unfolded value, inside the 64 KiB the decoder
processes. The body splits and `evil.exe` opens; the stored value is cut at
`header-value-depth` (`MIME_LONG_HEADER_VALUE`), but nothing the decoder
reads was lost, so `MIME_TRUNCATED_HEADER_VALUE` must not be raised.

Pcap crafted by `make-pcap.py` (`python3 make-pcap.py input.pcap`).

https://redmine.openinfosecfoundation.org/issues/9632
