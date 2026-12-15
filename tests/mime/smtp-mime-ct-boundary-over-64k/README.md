# Description

The same message as `smtp-mime-ct-boundary-under-64k` with `boundary=` at
about 70 KiB, past the 64 KiB the decoder processes: the value is cut before
it is read, so `MIME_TRUNCATED_HEADER_VALUE` is raised once.

Pcap crafted by `make-pcap.py` (`python3 make-pcap.py input.pcap`).

https://redmine.openinfosecfoundation.org/issues/9632
