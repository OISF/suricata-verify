# datasets-cidr-reload

Checks that a CIDR dataset defined in a rule is rebuilt from its load
file on rule reload.

The rule alerts on pings to an address in the `reload-cidr` set, which
starts with `10.200.0.0/24` from `cidr-1.lst`. The client pings once
(one alert), then adds `192.168.1.0/24` over the unix socket. It then
replaces the load file with `cidr-2.lst` (`172.16.0.0/12` only) and
runs `reload-rules`.

After the reload, `172.16.1.1` is in the set, while `10.200.0.1` and the
address added over the socket are not. A second ping does not alert,
so `eve.json` has one alert for sid 1.

Ticket: https://redmine.openinfosecfoundation.org/issues/8124
