Ticket #9424: the policy from the issue report. A hook carrier rule matching
``app-layer-protocol:unknown|tls`` plus a flow rule allowing TLS only for a
specific SNI.

The client sends TLS framed data whose handshake never completes, so the flow
rule can not decide it and the carrier must not hand over an arbitrary amount
of data to an unvalidated destination.

Expected result: accepted up to the bound, then blocked.
