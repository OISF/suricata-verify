import sys
from scapy.all import IP, TCP, Ether, wrpcap
c, s, cp, sp = "192.0.2.1", "192.0.2.2", 40000, 80
req = b"GET /x HTTP/1.1\r\nHost: probe.test\r\n\r\n"
resp = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nRESPMARK\n"
cs, ss = 1000, 5000
pk = []
def C(flags, seq, ack, data=b""): pk.append(Ether()/IP(src=c, dst=s)/TCP(sport=cp, dport=sp, flags=flags, seq=seq, ack=ack)/data)
def S(flags, seq, ack, data=b""): pk.append(Ether()/IP(src=s, dst=c)/TCP(sport=sp, dport=cp, flags=flags, seq=seq, ack=ack)/data)
C("S", cs, 0); S("SA", ss, cs+1); C("A", cs+1, ss+1)
C("PA", cs+1, ss+1, req)                      # 4: complete request
S("A", ss+1, cs+1+len(req))                   # 5: server ACK only: request parsed (IDS)
C("A", cs+1+len(req), ss+1)                   # 6: to-server visit, request done, no response frame yet
C("A", cs+1+len(req), ss+1)                   # 7: another to-server visit
S("PA", ss+1, cs+1+len(req), resp)            # 8: response
C("A", cs+1+len(req), ss+1+len(resp))         # 9: to-server visit after the response
C("FA", cs+1+len(req), ss+1+len(resp)); S("FA", ss+1+len(resp), cs+2+len(req)); C("A", cs+2+len(req), ss+2+len(resp))
wrpcap(sys.argv[1], pk)
