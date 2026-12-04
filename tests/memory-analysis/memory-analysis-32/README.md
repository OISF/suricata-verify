--memory-analysis is rejected with --unix-socket, since unix socket
mode doesn't set up the memcaps the analysis reads. Suricata exits 1
with an error.
