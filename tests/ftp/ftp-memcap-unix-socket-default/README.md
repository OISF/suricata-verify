Checks that memcap-show reports the FTP memcap default.

The configuration sets no FTP memcap, so the limit that FTPCheckMemcap enforces
is the 64 MiB default and memcap-show reports it as 64mb.

Issue: 8880
