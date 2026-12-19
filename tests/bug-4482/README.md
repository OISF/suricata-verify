# Bug 4482: Detection events not in rules

Redmine: https://redmine.openinfosecfoundation.org/issues/4482

The file decoder raises `file.*` events when SWF decompression fails,
and the detect engine raises `detect.*` events when it hits a limit.
These tests check that `app-layer-event:file.*` and `detect-event:`
rules match those events on the transaction that raised them, that the
events are logged as EVE anomalies once per packet, and that each
keyword rejects the other keyword's event names. The SWF tests enable
`swf-decompression`. Tests 10 to 16, 19 to 22, 24 to 26, 29, 30 and
32 to 34 use the shipped rules from `rules/app-layer-events.rules`.

## Test cases

### bug-4482-01

A corrupt CWS (zlib) file in an HTTP response raises `file.Z_DATA_ERROR`.
The `file_data` rule and the `app-layer-event` rule both alert, and the
event is logged as an anomaly.

### bug-4482-02 and bug-4482-06

All 13 `app-layer-event:file.*` rules and both `detect-event:` rules
load with `--strict-rule-keywords=all`, so an unknown event name fails
the test. SWF decompression is off, so the pcap raises no event and there
are no alerts.

### bug-4482-03 and bug-4482-04

CWS files that raise `file.INVALID_SWF_VERSION` and
`file.INVALID_SWF_LENGTH`.

### bug-4482-05

Two HTTP transactions in separate packets: a corrupt CWS file, then
plain text. The event from the first packet does not carry over to the
second.

### bug-4482-07, bug-4482-08 and bug-4482-09

Two pipelined HTTP responses in one TCP segment: corrupt then plain
(07), plain then corrupt (08), and corrupt twice (09). The event only
matches the transaction that raised it, and the packet logs it once.

### bug-4482-10 to bug-4482-13

One SWF file per event, each matched by its shipped rule:
`file.Z_UNKNOWN_ERROR` (a zlib header that asks for a preset
dictionary), `file.INVALID_SWF_LENGTH` and `file.INVALID_SWF_VERSION`
for ZWS (LZMA) files, and `file.LZMA_IO_ERROR` (invalid LZMA
properties).

### bug-4482-14

A valid ZWS file decompresses and raises no event.

### bug-4482-15 and bug-4482-16

A DNS query with 1025 questions raises `detect.TOO_MANY_BUFFERS`, which
`detect-event:TOO_MANY_BUFFERS` matches. A query with exactly 1024
questions raises nothing.

### bug-4482-17 and bug-4482-18

In strict mode, `app-layer-event:file.TOO_MANY_BUFFERS` and
`detect-event:Z_DATA_ERROR` fail to load.

### bug-4482-19 to bug-4482-22

DNS responses with 1024 names (19, 21) and 1025 names (20, 22), made of
A records (19, 20) or CNAME records, which have two names each (21, 22).
Only 1025 names raise `detect.TOO_MANY_BUFFERS`. With 1024, rules match
the last name with and without a fast pattern.

### bug-4482-23

A drop rule matches `file.Z_DATA_ERROR`. Drop rules run before alert
rules, so this only works because the `content` match on `file.data`
decompresses the file before any rule runs.

### bug-4482-24

The response from bug-4482-19 with only a rule that has no fast pattern.

### bug-4482-25 and bug-4482-26

DNS responses with 1024 and 1025 names spread over the question, answer,
authority and additional sections. The last name is in the additional
section. With 1024 names it is inspected and no event is raised.

### bug-4482-27

One rule has a `content` match on `file.data` and
`app-layer-event:file.Z_DATA_ERROR`, and matches. The same rule with an
event that isn't raised doesn't match.

### bug-4482-28

The response headers and the corrupt SWF body are in separate packets. A
rule on `http.stat_code` and `app-layer-event:file.Z_DATA_ERROR` matches.

### bug-4482-29 and bug-4482-30

Valid CWS and ZWS files in IPS mode, with a first packet too short to
start decompression. No event is raised.

### bug-4482-31

A rule with `http.uri` and a file decoder event fails to load, because
only responses raise these events.

### bug-4482-32

A ZWS file that ends 3 bytes after its header raises
`file.LZMA_DECODER_ERROR`.

### bug-4482-33

In IPS mode, a CWS file with only its header raises
`file.INVALID_SWF_LENGTH` once the connection closes.

### bug-4482-34

As bug-4482-33, with a chunked response whose trailer arrives in later
packets. The event is raised when the body ends.

## Events not covered

Traffic can't raise these events, so no test here fires them:

- `file.NO_MEMORY` and `detect.POST_MATCH_QUEUE_FAILED` need a failed
  memory allocation.
- `file.Z_STREAM_ERROR` means zlib was given a broken stream struct.
- `file.Z_BUF_ERROR`: zlib returns this when its input runs out, and the
  decoder then stops without raising an event.
- `file.LZMA_HEADER_TOO_SHORT_ERROR`: Suricata builds the LZMA header
  itself, so it is never short.
- `file.LZMA_MEMLIMIT_ERROR`: the LZMA library reports this as an I/O
  error, so exceeding the limit raises `file.LZMA_IO_ERROR` instead.
- `file.LZMA_XZ_ERROR` comes from the XZ decoder, which is never used,
  and `file.LZMA_UNKNOWN_ERROR` covers no remaining error codes.
