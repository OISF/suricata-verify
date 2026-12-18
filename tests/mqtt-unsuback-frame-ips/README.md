# mqtt-unsuback-frame-ips

MQTT reports a request transaction's to-client side as complete the
moment the request is parsed, so with pipelined requests a visit of an
earlier response can move the to-client inspect watermark past a later
transaction before that one's response has arrived. When the response
does come, its frames attach to a transaction the detection pass no
longer reaches: the attach has to reopen the direction for detection,
clearing the transaction's done mark and rewinding the watermark, or the
alert on the response frame is lost in inline mode while the same
capture alerts with IDS timings.

The capture is `mqtt5-unsub-userpass`: packet 10 pipelines two
UNSUBSCRIBEs (txs 2 and 3), packet 11 answers the first, packet 13 the
second. Frame-only to-client rules on each UNSUBACK pdu: sid 12 (first)
alerts even without the reopen, because its own response packet is what
moves the watermark; sid 11 (second) is the one that lands on a
transaction already passed. A capture cut before the FIN behaves the
same.

Expected: one alert for each of sid 11 and sid 12.

Capture reused from `../mqtt5-unsub-userpass/input.pcap`.
