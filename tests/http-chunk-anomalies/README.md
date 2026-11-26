# HTTP chunked framing anomalies

A chunked body is framed by the chunk size line and by the CRLF after each
chunk. Where either carries more than the grammar allows, a front end and a back
end can disagree on where a chunk ends - and how the bytes happen to be
segmented must not change what is reported.

Each condition is pinned to one flow, by port and transaction, with the anomaly
record behind the alert. test.rules enables every event locally, because some of
them ship commented out in `http-events.rules` - valid traffic does trigger them
(commonly through proxies that pad chunk sizes or emit a space before the CRLF).

| flow | condition |
|---|---|
| 11001 / 11002 | chunk size with a leading zero, request / response |
| 11003 / 11004 | chunk size padded with whitespace, request / response |
| 11005 / 11006 | chunk lines ending in a bare LF, request / response |
| 11007 / 11008 | chunk data followed by junk instead of CRLF, request / response |
| 11009 | extension on the size line *and* junk after the chunk data: two conditions sharing one flag word, both must report |
| 11010 | `hello\r` \| `\n0\r\n\r\n`: a clean CRLF split across a segment boundary, must not read as a bare LF |
| 11011 | `helloXY` \| `\r\n0\r\n\r\n`: junk that ends at the boundary, must still read as a bad separator |
| 11012 / 11014 | data after the size that is neither whitespace nor an extension (`0x5`, so 0 here and 5 for a base-16 reader), request / response |
| 11013 | request side of the split clean terminator |
| 11015 | a size with a leading zero in a body that never completes: the sender decides whether a request finishes |
| 11016 | junk after chunk data cut off from its CRLF by a segment boundary, with a request pipelined behind it: the junk belongs to the terminator, not to the next size line, so the second request must still be its own transaction |

`make-pcap.py` (python3 + scapy) generates `input.pcap` with fixed timestamps, so
regenerating gives the same bytes. Each part of a split flow is ACKed before the
next, so the reassembler keeps the segmentation instead of handing the parser one
contiguous call.
