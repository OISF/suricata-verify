# HTTP request smuggling

Suricata reports ambiguous HTTP body framing, where a front end and a back end
can end the same message at different bytes.

Each flow pins one condition, the transaction it lands on and the anomaly
record behind the alert:

| flow | condition |
|---|---|
| 11001 | `Transfer-Encoding` with `Content-Length` in a request |
| 11002 | the same conflict in a response |
| 11003 | `Content-Length` repeated with values that disagree |
| 11004 | `Transfer-Encoding` in HTTP/1.0, which does not define it |
| 11005 | `Content-Length` continued on a folding line |
| 11006 | an ambiguous request pipelined with a clean one, in the same segment |
| 11007 | `Transfer-Encoding` with `Content-Length`, chunked body never completes |
| 11008 | the same headers, capture ends before any body byte |
| 11009 | `Transfer-Encoding` with `Content-Length`, body is not a chunk size |
| 11010 | `Content-Length` repeated with the same value, must stay silent |

Flows 11007 and 11008 are the TE.CL case: the back end follows the
`Content-Length`, so the chunked body that libhtp waits for never arrives, and
the request never completes. An event raised only at completion would be lost
exactly where the attack is. Flow 11009 is the harsher variant: the body fails
the chunk parser outright, so the transaction is neither given body data nor
closed, and the parse itself has to report the framing.

The conditions are reported once per transaction and direction, so flows
11003-11006 also assert that a single ambiguous request yields a single event,
and 11006 asserts that the event stays on transaction 0.

`make-pcap.py` (python3 + scapy) generates `input.pcap` with fixed timestamps,
so regenerating gives the same bytes. Each part of a split flow is ACKed before
the next, so the reassembler keeps the segmentation.
