Mixed frame + app-layer keyword rules on HTTP/1.

Pins the transaction-pass semantics of a rule that combines a regular
app-layer keyword with a frame content (e.g. `http.content_type;
frame:http1.response;`): the two parts may be in opposite directions, the
fast pattern of such a rule stays in a regular buffer (an explicit
`fast_pattern` on the frame content must not make the rule dead), a
frame-buffer-first mixed rule still registers the app buffer listed after
it, the frame part is inspected per occurrence, and a rule whose regular
part is only a negated content is rejected at load time.

Needs the frames-as-tx-children engine change (Redmine #5640, Suricata 9
dev); without it these rules are rejected when they load. `input.pcap` is
built by `make_pcap.py`.
