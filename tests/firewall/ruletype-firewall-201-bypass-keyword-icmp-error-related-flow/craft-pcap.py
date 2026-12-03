#!/usr/bin/env python3
# Generates the pcaps (and draft rules) for the fw bypass corner-case tests.
# Run from the suricata-verify root; writes tests/firewall/zz-* scratch dirs:
#   zz-a-icmp-err-* -> ruletype-firewall-201-bypass-keyword-icmp-error-related-flow, ruletype-firewall-204-accept-flow-icmp-error-related-flow
#   zz-b-*          -> ruletype-firewall-202-bypass-keyword-app-filter-pipelined-td-earlier-tx
#   zz-c-gre-stats  -> ruletype-firewall-203-bypass-keyword-gre-stats
#   zz-d-*          -> ruletype-firewall-205-gre-drop-stats (same pcap as zz-c-gre-stats)
import os, sys
from scapy.all import IP, TCP, ICMP, GRE, Ether, wrpcap, raw

T = "tests/firewall"
HTTP_HOOKS = """accept:hook http1:request_started any any -> any any (sid:101;)
accept:hook http1:request_line any any -> any any (sid:102;)
accept:hook http1:request_body any any -> any any (sid:104;)
accept:hook http1:request_trailer any any -> any any (sid:105;)
accept:hook http1:request_complete any any -> any any (sid:106;)
accept:hook http1:response_started any any -> any any (sid:201;)
accept:hook http1:response_line any any -> any any (sid:202;)
accept:hook http1:response_headers any any -> any any (sid:203;)
accept:hook http1:response_body any any -> any any (sid:204;)
accept:hook http1:response_trailer any any -> any any (sid:205;)
accept:hook http1:response_complete any any -> any any (sid:206;)
"""
YAML = """%YAML 1.1
---
stats:
  enabled: yes
  interval: 8
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - stats
        - drop
        - alert:
            verdict: true
        - flow
        - http
"""
TEST = """requires:
  min-version: 9
args:
  - --simulate-ips
  - -k none
  - --runmode single
checks:
- filter:
    count: 0
    match:
      event_type: nonexistent
"""

def tcp_session(c, s, sport, reqs, t0=1.0, extra_after=None):
    """reqs: list of (request_bytes, response_bytes); one segment each.
    extra_after: dict idx -> list of packets inserted after exchange idx."""
    pk = []
    cs, ss = 1000, 5000
    def P(src, dst, sp, dp, fl, seq, ack, data=b""):
        return Ether()/IP(src=src, dst=dst)/TCP(sport=sp, dport=dp, flags=fl, seq=seq, ack=ack)/data
    pk.append(P(c, s, sport, 80, "S", cs, 0)); cs += 1
    pk.append(P(s, c, 80, sport, "SA", ss, cs)); ss += 1
    pk.append(P(c, s, sport, 80, "A", cs, ss))
    for i, (rq, rs) in enumerate(reqs):
        pk.append(P(c, s, sport, 80, "PA", cs, ss, rq)); cs += len(rq)
        pk.append(P(s, c, 80, sport, "A", ss, cs))
        pk.append(P(s, c, 80, sport, "PA", ss, cs, rs)); ss += len(rs)
        pk.append(P(c, s, sport, 80, "A", cs, ss))
        if extra_after and i in extra_after:
            pk.extend(extra_after[i])
    pk.append(P(c, s, sport, 80, "FA", cs, ss)); cs += 1
    pk.append(P(s, c, 80, sport, "FA", ss, cs)); ss += 1
    pk.append(P(c, s, sport, 80, "A", cs, ss))
    return pk

def req(uri, host):
    return f"GET {uri} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()
def rsp(body=b"hello"):
    return b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body

def stamp(pk, t0=1000.0):
    for i, p in enumerate(pk):
        p.time = t0 + i * 0.01
    return pk

def write(name, pk, fw, td):
    d = os.path.join(T, name)
    os.makedirs(d, exist_ok=True)
    wrpcap(os.path.join(d, "input.pcap"), stamp(pk))
    open(os.path.join(d, "firewall.rules"), "w").write(fw)
    open(os.path.join(d, "td.rules"), "w").write(td)
    open(os.path.join(d, "suricata.yaml"), "w").write(YAML)
    open(os.path.join(d, "test.yaml"), "w").write(TEST)

C, S = "10.0.0.1", "10.0.0.2"

# A: ICMP dest-unreach (embedding the TCP tuple) hits an ICMP fw bypass rule.
def icmp_err():
    emb = IP(src=C, dst=S)/TCP(sport=40001, dport=80, flags="A", seq=1)
    return [Ether()/IP(src=S, dst=C)/ICMP(type=3, code=1)/raw(emb)[:28]]
pkA = tcp_session(C, S, 40001, [(req("/alpha", "a.example"), rsp()),
                                (req("/evil", "a.example"), rsp(b"evil"))],
                  extra_after={0: icmp_err()})
fwA = """accept:hook tcp:all any any -> any any (sid:100;)
drop:flow,alert http1:request_line any any -> any any (msg:"fw deny evil"; http.uri; content:"/evil"; sid:300;)
accept:hook http1:request_headers any any -> any any (sid:103;)
""" + HTTP_HOOKS
for v, icmprule in [("bypass", 'accept:flow,alert icmp:all any any -> any any (msg:"icmp bypass"; bypass; sid:1;)'),
                    ("acceptflow", 'accept:flow,alert icmp:all any any -> any any (msg:"icmp accept flow"; sid:1;)'),
                    ("acceptpkt", 'accept:packet,alert icmp:all any any -> any any (msg:"icmp accept packet"; sid:1;)')]:
    write(f"zz-a-icmp-err-{v}", pkA, icmprule + "\n" + fwA,
          'alert http any any -> any any (msg:"TD evil"; http.uri; content:"/evil"; sid:900;)\n')

# B: pipelined requests in one segment: tx1 TD side effect before tx2 fw bypass.
pipe = req("/one", "a.example") + req("/two", "bypass.example")
pkB = tcp_session(C, S, 40001, [(pipe, rsp() + rsp())]) + \
      tcp_session(C, S, 40002, [(req("/beta", "a.example"), rsp())])
fwB = """accept:hook tcp:all any any -> any any (sid:100;)
accept:flow,alert http1:request_headers any any -> any any (msg:"bypass"; http.host; content:"bypass.example"; bypass; sid:103;)
accept:hook http1:request_headers any any -> any any (http.host; content:!"bypass.example"; sid:107;)
""" + HTTP_HOOKS
tdB = """alert http any any -> any any (msg:"TD tx1 setter"; http.uri; content:"/one"; hostbits:set,probe,src; sid:900;)
alert http any any -> any any (msg:"probe"; http.uri; content:"/beta"; hostbits:isset,probe,src; sid:901;)
alert http any any -> any any (msg:"control"; http.uri; content:"/beta"; sid:902;)
"""
write("zz-b-pipelined-td-before-bypass", pkB, fwB, tdB)

# C: tunnel (GRE) vs plain stats for a packet:filter bypass.
inner = tcp_session(C, S, 40001, [(req("/alpha", "a.example"), rsp())])
def gre(p):
    i = p[IP]
    return Ether()/IP(src="192.168.0.1" if i.src == C else "192.168.0.2",
                      dst="192.168.0.2" if i.src == C else "192.168.0.1")/GRE(proto=0x0800)/i
fwC = """accept:flow,alert tcp:all any any -> any 80 (msg:"pkt bypass"; flow:to_server,established,no_stream; content:"a.example"; bypass; sid:1;)
accept:hook tcp:all any any -> any any (sid:100;)
accept:hook ip:all any any -> any any (ip_proto:47; sid:50;)
accept:hook http1:request_headers any any -> any any (sid:103;)
""" + HTTP_HOOKS
write("zz-c-plain-stats", inner, fwC, "")
write("zz-c-gre-stats", [gre(p) for p in inner], fwC, "")
# D: GRE vs plain stats for a fw drop (no bypass; runs on main).
fwD = """accept:hook tcp:all any any -> any any (sid:100;)
accept:hook ip:all any any -> any any (ip_proto:47; sid:50;)
drop:flow,alert http1:request_line any any -> any any (msg:"fw deny"; http.uri; content:"/alpha"; sid:300;)
accept:hook http1:request_headers any any -> any any (sid:103;)
""" + HTTP_HOOKS
write("zz-d-plain-fwdrop", inner, fwD, "")
write("zz-d-gre-fwdrop", [gre(p) for p in inner], fwD, "")
print("ok")
