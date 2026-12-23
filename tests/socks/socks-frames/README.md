# Test Purpose

Same traffic as the socks-http test, with app layer frames enabled: one
`pdu` frame per SOCKS request message, and a `connect.domain` frame for the
CONNECT target name. The rules match on both frame types.

Feature: Redmine #4965

Redmine: #4965
