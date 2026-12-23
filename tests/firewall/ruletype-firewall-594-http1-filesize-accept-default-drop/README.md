Tests a firewall accept rule that has to wait for the end of an HTTP download,
with `drop:flow` as the response-body default policy. The rule has no `<` before
the hook name, so it does not accept packets while it waits: the default policy
drops the flow at the first packet of the body.
`ruletype-firewall-551-http1-filesize-download-accept` has a rule with `<`, which
accepts the download.
