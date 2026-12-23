# datasets-cidr-reload-yaml

Checks that a CIDR dataset defined in the config keeps its entries on rule
reload.

The set `yaml-cidr` loads `172.16.0.0/12` from `cidr.lst`. The client adds
`10.200.0.0/24` over the unix socket, writes a different range to
`cidr.lst` and runs `reload-rules`. The set still holds both entries and
not the new range. A ping to `10.200.0.1` alerts on the `isset` rule before
and after the reload.

Ticket: https://redmine.openinfosecfoundation.org/issues/8124
