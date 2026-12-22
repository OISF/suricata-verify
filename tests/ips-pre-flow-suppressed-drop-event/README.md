Expectation
-----------

The `drop` rule 1 on the `pre_flow` hook never reaches its threshold: it drops nothing. Rule 3
drops the flow. The drop events of the later packets of the flow (reason `flow drop`) do not name
rule 1.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
