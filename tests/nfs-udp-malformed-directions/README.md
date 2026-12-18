nfs-udp-malformed-directions: UDP corrupt-datagram events alert on their
own direction only

Two v3/UDP flows, each locked in by a LOOKUP pair, then one corrupt
datagram per flow: on flow A to server, on flow B to client. Each corrupt
datagram raises malformed_data on an event-only transaction that carries
the datagram's direction (AppLayerTxData::for_direction), so the
opposite-direction rule must not fire on it: flow A alerts sid 2223000
once and never 2223001, flow B the twin.

Each flow ends with one more valid datagram in the opposite direction
(a reply retransmission on A, a fresh request on B): the corrupt
datagram alone would be the flow's last inspection point, the opposite
rule would never touch the event transaction, and the test would pass
on the unfixed engine. On the unfixed head the follow-up datagrams make
each flow alert both rules (four alerts); fixed, only the own-direction
rules fire (two).

The direction scoping for these transactions mirrors the TCP fix; without
it both UDP handlers set updated_ts and updated_tc with no skip-inspect
flag and each corrupt datagram fired both rules.

Regenerate input.pcap with python3 gen.py.
