Tests a firewall LTE rule that combines a file_data fast pattern with
filesize on an HTTP download that does not fit `filesize:<1000`. No packet is
dropped while the rule waits for the 66560-byte file; once the file is closed
the fail-closed default app policy for response-body drops the flow.
`ruletype-firewall-551-http1-filesize-download-accept` is the accepting case.
