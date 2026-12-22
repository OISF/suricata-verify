Expectation
-----------

A `pass:flow` rule on the `pre_flow` hook with a `threshold` passes both sessions of the
client: `threshold` limits the alerts of a rule, not its action. The `drop http` rule
matches in neither of them.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
