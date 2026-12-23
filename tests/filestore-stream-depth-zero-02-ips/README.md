# file-store.stream-depth 0 is unlimited (IPS)

The `filestore-stream-depth-zero-01` flow, run with `--simulate-ips`.

`stream.reassembly.depth: 20kb`, `file-store.stream-depth: 0`. The
documentation says 0 is unlimited for the file-store stream-depth, so once
the filestore rule matched the flow is reassembled completely.

The client sends an HTTP POST request of 30000 bytes (67 byte header), each
1460 byte segment ACKed by the server right away. `EVIL` sits at offset
25000, beyond the global depth. The whole body must be stored and the
`file.data` rule must match.

## Pcap

Crafted with `depth_gen.py` (scapy):

    python3 depth_gen.py input.pcap --http --burst 30000 --marker-at 25000 --dport 80 --ack-now
