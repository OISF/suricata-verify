# Redmine feature 9205 — long session and split first segment, option on

Same capture as `feature-9205-dnp3-recovery-session-off`, with
`app-layer.protocols.dnp3.resync-on-link-error=yes`. The long session behaves
as with the option off. The second flow is seen from its handshake, so protocol
detection does not search past offset 0 (it does only for sessions picked up
mid-stream, see `feature-9205-dnp3-recovery-midstream-resync`); the server
never answers, so the flow is not detected as DNP3 and the request is not
logged, as with the option off.
