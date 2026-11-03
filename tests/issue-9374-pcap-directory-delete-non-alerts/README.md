# Description

Regression test for `pcap-file.delete-when-done: non-alerts` in pcap
directory mode (`-r <directory>`).

All alerts in this capture are raised on flow timeout pseudo packets during
the end-of-run flow drain. In directory mode the per-file state used to be
released, and the file deleted, as soon as the file had been read, before
that drain ran. The alerts were then counted against no file and the capture
was deleted despite alerting. The last file is now kept until thread deinit,
which runs after the drain, so the delete decision sees its alerts and the
file is preserved.

The pcap is kept in `pcaps/` so the runner does not pass it with `-r` itself.
A setup step copies it into a directory under the output directory, so a
failing run deletes the copy and not the test input.

## Pcap

Same capture as `issue-9362-pcap-directory-uaf`: 25 synthetic TCP flows to
port 80, each left open, one carrying the string the marker rule matches.
Contains no real traffic.

## Ticket

https://redmine.openinfosecfoundation.org/issues/9374
