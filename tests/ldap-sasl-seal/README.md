# LDAP SASL security layer

Verify LDAP parser handling after a SASL bind completes:

1. Flow `10.0.0.1 -> 10.0.0.2`: a two-stage `GSS-SPNEGO` SASL bind
   (`sasl_bind_in_progress` followed by `success`) followed by SASL-wrapped
   PDUs in both directions. Once the first wrapped PDU does not parse as LDAP,
   the parser stops parsing the flow without raising `invalid_data`, parser
   errors, or leaving an incomplete `ldap.pdu` frame open.
2. Flow `10.0.0.3 -> 10.0.0.4`: a `GSS-SPNEGO` SASL bind that negotiates
   authentication only (no security layer). Subsequent plaintext `SearchRequest`
   and `UnbindRequest` PDUs continue parsing normally.
3. Flow `10.0.0.5 -> 10.0.0.6`: a failed SASL bind (`invalid_credentials`)
   followed by non-LDAP bytes. Because the bind did not succeed, a parser error
   is raised as usual.
4. Flow `10.0.0.7 -> 10.0.0.8`: an auth-only `GSS-SPNEGO` SASL bind followed
   by a plaintext `SearchRequest` and then invalid bytes. Parsing the plaintext
   PDU clears the pending SASL security layer state, so the later invalid bytes
   raise `invalid_data` and a parser error instead of being swallowed.

