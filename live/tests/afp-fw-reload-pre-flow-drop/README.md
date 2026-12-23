A firewall that drops everything in the `pre_flow` hook, by rules and by the
default policy of the hook, still completes a rule reload. No traffic is sent:
the worker threads are idle and only see the packet Suricata injects for the
reload.

Ticket: https://redmine.openinfosecfoundation.org/issues/10320
