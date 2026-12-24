Tests that a threat detection rule can drop an HTTP download while a firewall
accept rule waits for the end of the file. `filesize:<100000` decides once the
file is closed. The threat detection rule matches the start of the file and
has to drop the flow before that.
