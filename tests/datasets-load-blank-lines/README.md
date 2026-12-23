# Description

Blank lines in a dataset load file are skipped. Each of the `string`,
`md5`, `sha256`, `ipv4` and `ip` files starts, ends and is split up by
blank lines. All five rules load, and a value that follows a blank line
is in each set. The test runs with `--init-errors-fatal`, under which a
blank line in an `ipv4` or `ip` file used to stop Suricata at startup.

Ticket: https://redmine.openinfosecfoundation.org/issues/8124
