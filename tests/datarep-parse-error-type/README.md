# Description

A `datarep` rule gives a valid `type` and `load`, then a second `type`
with an unknown value. The parser returns an error after the set's
type and load file are already filled in, and the rule must fail to
load. The summary line shows 1 rule loaded and 1 failed.
