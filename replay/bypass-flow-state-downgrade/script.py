from scapy.all import *

# One UDP flow. Its first packet is inside PPPoE: it triggers the bypass rule
# and the flow is bypassed in the XDP filter, with flow table entries for the
# plain (Ethernet/IP/UDP) packets of the flow. The XDP filter does not parse
# PPPoE, so the PPPoE packets of the flow still reach Suricata. The second one,
# 1s after the bypass, leaves the flow capture-bypassed. The 3 plain packets
# that follow, 2s after the bypass, are dropped by the XDP filter. The third
# PPPoE packet, 4s after the bypass, arrives more than
# flow-timeouts.udp.bypassed / 2 (6s / 2) after it, so the flow is switched to
# local bypass: the counters of its XDP map entries are read a last time and
# the entries are removed. The 5 plain packets that follow are not
# capture-bypassed anymore and reach Suricata instead of being dropped by the
# XDP filter.

sip, dip = "10.0.0.1", "10.0.0.2"
sport, dport = 12345, 5555

def plain(seq):
    return Ether() / IP(src=sip, dst=dip) / UDP(sport=sport, dport=dport) / Raw(load=bytes([seq]) * 64)

def pppoe(seq):
    return (Ether(type=0x8864) / PPPoE(sessionid=0x1234) / PPP(proto=0x0021) /
            IP(src=sip, dst=dip) / UDP(sport=sport, dport=dport) / Raw(load=bytes([seq]) * 64))

pkts = []
t0 = 1700000000.0

p = pppoe(0); p.time = t0; pkts.append(p)
p = pppoe(1); p.time = t0 + 1.0; pkts.append(p)
for i in range(3):
    p = plain(20 + i); p.time = t0 + 2.0 + i * 0.1; pkts.append(p)
p = pppoe(2); p.time = t0 + 4.0; pkts.append(p)
for i in range(5):
    p = plain(10 + i); p.time = t0 + 4.5 + i * 0.1; pkts.append(p)

wrpcap("input.pcap", pkts)
