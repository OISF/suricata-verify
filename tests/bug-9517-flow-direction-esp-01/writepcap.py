#!/usr/bin/env python
from scapy.all import *

pkts = []

# Same SPI in both directions, interleaved
for seq in (1, 2):
    pkts += Ether()/ \
        IP(src='190.0.0.1', dst='190.0.0.2')/ \
        ESP(spi=123, seq=seq)
    pkts += Ether()/ \
        IP(src='190.0.0.2', dst='190.0.0.1')/ \
        ESP(spi=123, seq=seq)

wrpcap('input.pcap', pkts)
