import sys
from scapy.all import IP, TCP, Ether, wrpcap
c, s, cp, sp = "192.0.2.1", "192.0.2.2", 40000, 80
req = b"GET /x HTTP/1.1\r\nHost: probe.test\r\n\r\n"
chunks = [b"AAAA body one ", b"AAAA body two ", b"AAAA body three ", b"AAAA tail\n"]
body = b"".join(chunks)
hdr = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n" % len(body)
cs, ss = 1000, 5000
pk = []
def C(flags, seq, ack, data=b""): pk.append(Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")/IP(src=c, dst=s)/TCP(sport=cp, dport=sp, flags=flags, seq=seq, ack=ack)/data)
def S(flags, seq, ack, data=b""): pk.append(Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")/IP(src=s, dst=c)/TCP(sport=sp, dport=cp, flags=flags, seq=seq, ack=ack)/data)
C("S", cs, 0); S("SA", ss, cs+1); C("A", cs+1, ss+1)
C("PA", cs+1, ss+1, req)
S("A", ss+1, cs+1+len(req))
seq = ss+1
for d in [hdr] + chunks:
    S("PA", seq, cs+1+len(req), d); seq += len(d)
    C("A", cs+1+len(req), seq)
C("FA", cs+1+len(req), seq); S("FA", seq, cs+2+len(req)); C("A", cs+2+len(req), seq+1)
wrpcap(sys.argv[1], pk)
