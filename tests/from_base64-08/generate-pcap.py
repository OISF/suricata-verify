# Writes one HTTP GET flow per URI argument.
# Usage: python3 generate-pcap.py input.pcap '/Zm9vYmFyYmF6cXV4!!' '/Zm 9v Ym Fy'
import sys
from scapy.all import IP, TCP, Ether, wrpcap
def flow(sport, uri, t0):
    req = b"GET " + uri + b" HTTP/1.1\r\nHost: example.com\r\n\r\n"
    resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    c, s, dp = '10.16.1.10', '10.16.1.11', 80
    E = Ether(src='00:16:3e:00:00:01', dst='00:16:3e:00:00:02'); R = Ether(src='00:16:3e:00:00:02', dst='00:16:3e:00:00:01')
    cs, ss = 1000, 5000; n, m = len(req), len(resp)
    p = [E/IP(src=c,dst=s)/TCP(sport=sport,dport=dp,flags='S',seq=cs), R/IP(src=s,dst=c)/TCP(sport=dp,dport=sport,flags='SA',seq=ss,ack=cs+1),
         E/IP(src=c,dst=s)/TCP(sport=sport,dport=dp,flags='A',seq=cs+1,ack=ss+1), E/IP(src=c,dst=s)/TCP(sport=sport,dport=dp,flags='PA',seq=cs+1,ack=ss+1)/req,
         R/IP(src=s,dst=c)/TCP(sport=dp,dport=sport,flags='PA',seq=ss+1,ack=cs+1+n)/resp,
         E/IP(src=c,dst=s)/TCP(sport=sport,dport=dp,flags='FA',seq=cs+1+n,ack=ss+1+m), R/IP(src=s,dst=c)/TCP(sport=dp,dport=sport,flags='FA',seq=ss+1+m,ack=cs+2+n),
         E/IP(src=c,dst=s)/TCP(sport=sport,dport=dp,flags='A',seq=cs+2+n,ack=ss+2+m)]
    for i, pk in enumerate(p): pk.time = t0 + i*0.001
    return p
out = sys.argv[1]; pkts = []
for i, uri in enumerate(sys.argv[2:]):
    pkts += flow(40000 + i, uri.encode(), 1760000000 + 10 * i)
wrpcap(out, pkts)
