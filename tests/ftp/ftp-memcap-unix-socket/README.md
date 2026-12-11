Checks the unix socket memcap commands for FTP.

memcap-show reads back the limit that FTPCheckMemcap enforces, so it reports
the 10mb the configuration asked for. memcap-set then raises the limit to 32mb
and removes it with 0, and each memcap-show that follows returns the value that
was just set. 0 is accepted and reported as unlimited, as it is for the HTTP
and stream memcaps.

Issue: 8880
