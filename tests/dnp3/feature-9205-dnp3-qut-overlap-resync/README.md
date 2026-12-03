# Redmine feature 9205 — real attack traffic, option on

Same capture as `feature-9205-dnp3-qut-overlap-off`, with
`app-layer.protocols.dnp3.resync-on-link-error=yes`: the twelve transactions are logged and no link-layer
event is raised, since the tail is the start of the mid-stream pickup. Protocol detection finds the start
sequence past offset 0 in the to-client direction too, so there is no one-direction detection anomaly.
