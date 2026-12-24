Tests a firewall drop rule that has to wait for the end of an HTTP download,
with `drop:flow` as the response-body default policy. No rule accepts the
body, so the default policy drops the flow at the first packet of the body
instead of waiting for the file.
`ruletype-firewall-590-http1-filehash-drop-default-accept` has the same rules
with a default policy that accepts.
