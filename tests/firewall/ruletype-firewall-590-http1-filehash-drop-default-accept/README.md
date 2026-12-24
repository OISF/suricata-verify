Tests a firewall drop rule that has to wait for the end of an HTTP download.
`filesha256` decides once the 66560-byte file is closed. Until then the
response-body default policy, `accept:hook`, decides on the packets, so
nothing is dropped before the rule matches.
`ruletype-firewall-591-http1-filehash-drop-default-drop` has the same rules
with a default policy that drops.
