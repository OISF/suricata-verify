A password-only device, the login failing. The result phase opens on
the failure line, not on the password prompt, so the exchange is
accepted while the result is pending and dropped at the line that
carries it.

  python3 craft.py telnet-fail.pcap   # regenerates the capture
