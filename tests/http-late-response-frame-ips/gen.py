import sys
from scapy.all import IP, TCP, Ether, wrpcap
c, s, cp, sp = "192.0.2.1", "192.0.2.2", 40000, 80
req = b"GET /x HTTP/1.1\r\nHost: probe.test\r\n\r\n"
resp = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nRESPMARK\n"
cs, ss = 1000, 5000
pk = []
def C(flags, seq, ack, data=b""): pk.append(Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")/IP(src=c, dst=s)/TCP(sport=cp, dport=sp, flags=flags, seq=seq, ack=ack)/data)
def S(flags, seq, ack, data=b""): pk.append(Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")/IP(src=s, dst=c)/TCP(sport=sp, dport=cp, flags=flags, seq=seq, ack=ack)/data)
C("S", cs, 0); S("SA", ss, cs+1); C("A", cs+1, ss+1)
C("PA", cs+1, ss+1, req)
S("A", ss+1, cs+1+len(req))
S("PA", ss+1, cs+1+len(req), resp)
C("A", cs+1+len(req), ss+1+len(resp))
C("FA", cs+1+len(req), ss+1+len(resp)); S("FA", ss+1+len(resp), cs+2+len(req)); C("A", cs+2+len(req), ss+2+len(resp))
wrpcap(sys.argv[1], pk)
