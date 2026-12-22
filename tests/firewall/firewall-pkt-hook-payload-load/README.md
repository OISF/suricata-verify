Expectation
-----------

Firewall rules that use a payload keyword on a packet hook are loaded: `tcp`
and `ip` on each of the `all`, `flow_start`, `pre_flow` and `pre_stream`
hooks, `udp` and `icmp` on `all`, `flow_start` and `pre_flow`, and `tcp:all`
with `content` modifiers, `pcre`, `byte_test`, `byte_jump` and `isdataat`.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/9224
