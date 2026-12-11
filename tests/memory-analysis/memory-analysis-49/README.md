With the HTTP parser disabled, an unset app-layer.protocols.http.memcap
doesn't stop a start with a memory limit: the check before the rules
load leaves out the memcaps of disabled parsers.
