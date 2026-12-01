Tests a firewall LTE rule that combines a file_data fast pattern with
filesize on an HTTP download. The rule's fast pattern matches only the first
part of the 66560-byte file; filesize decides once the file is closed. The
download fits `filesize:<100000`, so the rule accepts the transaction and
alerts when the file is closed, and no packet is dropped before that.
`ruletype-firewall-552-http1-filesize-download-drop` is the same capture with
a file that does not fit.
