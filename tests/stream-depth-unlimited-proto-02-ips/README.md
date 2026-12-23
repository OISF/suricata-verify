# A protocol stream-depth doesn't lower an unlimited reassembly depth (IPS)

The `stream-depth-unlimited-proto-01` flow, run with `--simulate-ips`.

`stream.reassembly.depth: 0` (unlimited) with
`app-layer.protocols.imap.stream-depth: 20kb`. A protocol depth is only used
when it is greater than the global depth, so the IMAP flow must be reassembled
completely.

The client sends 30690 bytes of `NOOP` commands, then `a3 EVIL` with the
marker split over two packets, so only the reassembled stream has it. The raw
rule must match.

## Pcap

Crafted with `imap_gen.py` (scapy):

    python3 imap_gen.py input.pcap
