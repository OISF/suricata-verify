# datasets-cidr-update

Checks that alerts follow changes made to a CIDR dataset over the unix
socket.

Sid 1 uses `isset` and sid 2 `isnotset` on the same set, matched against
the ping target `10.200.0.1`. Sid 3 alerts on every ping. The client pings
after each step and checks the alert counts:

1. The set holds only `10.201.0.0/24`: sid 2 alerts.
2. `10.200.0.0/24` is added: sid 1 alerts.
3. `10.201.0.0/24` is removed: sid 1 still alerts.
4. `10.200.0.0/24` is removed: sid 2 alerts.
5. `10.128.0.0/9` is added: sid 1 alerts.
6. The set is cleared: sid 2 alerts.

Ticket: https://redmine.openinfosecfoundation.org/issues/8124
