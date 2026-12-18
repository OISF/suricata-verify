# http-xdir-candidate-overrun-ids

The cross-direction candidate merge in `DetectRunTx()` appends the
other direction's stored rules after the candidates already collected,
so the candidate array has to be sized for both.

* `sid 1`: mixed rule whose response frame part never matches; it stays
  stored non-final on the request side.
* sids 2 and 3: response rules without a fast pattern (pcre only), each
  entering the candidate list twice per response visit.

At the first response visit with them the array holds exactly its full
count of candidates; the merge would then write sid 1 past its end,
aborting the run with a malloc error.

Expected: 1 http event, 0 alerts.

Regenerate: python3 gen.py input.pcap

These rules mix a regular app-layer keyword with a `frame:` part:
main validates that combination against its flow-container frame model
and rejects it at load ("can't mix app-layer buffer and frame
inspection"), so the test needs the tx-child model build.
