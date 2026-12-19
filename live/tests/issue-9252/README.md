# EVE rule metadata on the first Unix socket PCAP

Verifies that Suricata logs rule metadata for the first PCAP submitted
with `pcap-file` in `--unix-socket` mode, without a rule reload.

The client submits `tests/eve-metadata/testmyids.pcap` and waits for
processing to finish before requesting shutdown. The EVE alert for the
curl request must include the `first_pcap` tag in `alert.metadata.tag`
and the `http` object. The `flow` object must be absent because the test
disables flow metadata.

## Reference

- Redmine ticket 9252 — https://redmine.openinfosecfoundation.org/issues/9252
