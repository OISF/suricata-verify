Checks that an FTP memcap of 0 means unlimited.

This runs the pcap from ftp-memcap-response-line, whose reply to USER is about
3000 bytes. With the memcap set to 0 that reply is stored and logged with its
331 completion code, and ftp.memcap stays at 0.

Issue: 8880
