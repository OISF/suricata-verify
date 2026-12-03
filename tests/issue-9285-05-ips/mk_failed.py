import sys
from scapy.all import IP, TCP, Ether, wrpcap
C, Sv, cp, sp = "10.0.0.1", "10.0.0.2", 40000, 9999
pkts = []
t = 1700000000.0
def add(p):
    global t
    t += 0.01
    p.time = t
    pkts.append(p)
cs, ss = 1000, 5000
add(Ether()/IP(src=C, dst=Sv)/TCP(sport=cp, dport=sp, flags="S", seq=cs))
add(Ether()/IP(src=Sv, dst=C)/TCP(sport=sp, dport=cp, flags="SA", seq=ss, ack=cs+1))
add(Ether()/IP(src=C, dst=Sv)/TCP(sport=cp, dport=sp, flags="A", seq=cs+1, ack=ss+1))
cs += 1; ss += 1
for i in range(6):
    data = bytes([0x7a]) * 600
    add(Ether()/IP(src=C, dst=Sv)/TCP(sport=cp, dport=sp, flags="PA", seq=cs, ack=ss)/data); cs += len(data)
    add(Ether()/IP(src=Sv, dst=C)/TCP(sport=sp, dport=cp, flags="A", seq=ss, ack=cs))
    data = bytes([0x79]) * 600
    add(Ether()/IP(src=Sv, dst=C)/TCP(sport=sp, dport=cp, flags="PA", seq=ss, ack=cs)/data); ss += len(data)
    add(Ether()/IP(src=C, dst=Sv)/TCP(sport=cp, dport=sp, flags="A", seq=cs, ack=ss))
wrpcap(sys.argv[1], pkts)
print("wrote", len(pkts))
