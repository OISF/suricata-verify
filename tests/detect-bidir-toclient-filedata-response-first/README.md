# detect-bidir-toclient-filedata-response-first

A transactional (`=>`) pair whose toclient half inspects `file.data`, in the
response-first ordering: the response completes and is inspected at pcap_cnt 5,
before the request headers complete at pcap_cnt 6. The toserver pass of the
last request packet therefore runs the pair's toclient half itself.

The request is a PUT with a 40000 byte body, which is a file for `file.data`
and above the default `request-body-minimal-inspect-size` (32768), so the
getter advances `content_inspected` when it fetches even with http body-inline,
i.e. under `--simulate-ips`. The response carries a small body so the toclient
half has a response file to look at.

## What this test pins

| sid | rule | expected |
|---|---|---|
| 21 | ordinary `flow:to_client; file.data; content:"RESPBODY"` | 1 alert at pcap_cnt 5 |
| 12 | `=>` pair, toserver `http.connection` "REQMARK" against toclient `file.data` "RESPBODY" | **0 alerts** |

`sid 21` is the control: the response body is a file and an ordinary rule sees
it, so sid 12's zero is a property of the pair and not of the capture.

## The zero is a known limitation

In this ordering the toclient side is complete and inspected at pcap_cnt 5, so
the response file is pruned before the toserver pass runs the pair's toclient
half, and that half finds no file. The pair therefore never closes, even though
its toclient condition would match — a false negative inherent to the
response-first close for `file.data`.

This is asserted as `count: 0` so the behaviour is pinned rather than
unnoticed. Closing the pair here would change when `=>` pairs may match, so it
is deliberately not part of the direction-cache work: when it is addressed, this
check goes red on purpose and this table has to be updated with it.

## Artifacts

`generate.py` regenerates `input.pcap` (regular libpcap, `tshark`-validated:
the response is parsed as `HTTP/1.1 200 OK` with `Content-Length: 8`, and the
request as a `PUT` with `Connection: REQMARK` and `Content-Length: 40000`).
