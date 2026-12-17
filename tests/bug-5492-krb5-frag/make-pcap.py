#!/usr/bin/env python3
"""
Redmine #5492 reproducer.

Kerberos clients (Windows / Synology) open a KRB5 TCP session and send the
4-byte record header (pktlength) as its own segment, then the message body
as the next segment.

Flow 1 (the FP case):  request split into 4B header + 181B body, answered
with a KRB-ERROR (PREAUTH_REQUIRED).
Flow 2 (control):      the same exchange, request in one 185B segment.

The payloads are the real AS-REQ and KRB-ERROR from the ticket capture
(realm AD.NWRA.COM, user FIRESAFE01$).
"""
import sys
from scapy.all import Ether, IP, TCP, Raw, wrpcap

HDR4 = bytes.fromhex("000000b5")
BODY181 = bytes.fromhex(
    "6a81b23081afa103020105a20302010aa30e300c300aa10402020095a2020400"
    "a4819230818fa00703050040810000a1183016a003020101a10f300d1b0b464952"
    "4553414645303124a20d1b0b41442e4e5752412e434f4da320301ea003020102a117"
    "30151b066b72627467741b0b41442e4e5752412e434f4da511180f323032323038"
    "30393131303730335aa611180f32303232303930383031303730335aa70602047ef3"
    "6c4da80b3009020112020111020117")
ERR207 = bytes.fromhex(
    "000000cb7e81c83081c5a003020105a10302011ea411180f323032323038303930"
    "31303730335aa5050203027307a603020119a90d1b0b41442e4e5752412e434f4d"
    "aa20301ea003020102a11730151b066b72627467741b0b41442e4e5752412e434f"
    "4dac69046730653042a103020113a23b04393037302ea003020112a1271b254144"
    "2e4e5752412e434f4d686f7374666972657361666530312e61642e6e7772612e63"
    "6f6d3005a0030201173009a103020102a20204003009a103020110a20204003009"
    "a10302010fa2020400")

assert len(HDR4) == 4 and len(BODY181) == 181 and len(ERR207) == 207

CIP, SIP = "10.0.0.1", "192.168.0.2"
CMAC, SMAC = "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"
BASE_T = 1659954423.223577  # 2022-08-09 01:07:03 UTC, like the ticket pcap


class TcpFlow:
    """Minimal stateful TCP session between client and server."""

    def __init__(self, sport, base_t):
        self.sport = sport
        self.t = base_t
        self.cseq = 1  # client ISN is 0
        self.sseq = 1  # server ISN is 0
        self.cack = 1
        self.sack = 1

    def pkt(self, src, dst, sport, dport, seq, ack, payload=b"", flags="A", dt=0.0, win=29200):
        self.t += dt
        ip = IP(src=src, dst=dst)
        tcp = TCP(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags,
                  window=win, options=[("MSS", 1460)] if flags == "S" else [])
        e = Ether(src=CMAC if src == CIP else SMAC,
                  dst=SMAC if src == CIP else CMAC) / ip / tcp
        if payload:
            e /= Raw(load=payload)
        e.time = self.t
        return e

    def handshake(self):
        p = []
        p.append(self.pkt(CIP, SIP, self.sport, 88, 0, 0, flags="S", dt=0.0))
        p.append(self.pkt(SIP, CIP, 88, self.sport, 0, 1, flags="SA", dt=0.0004, win=8192))
        p.append(self.pkt(CIP, SIP, self.sport, 88, 1, 1, dt=0.0002))
        return p

    def request(self, payload, split):
        """Send the AS-REQ; split=True sends the 4-byte header first."""
        p = []
        if split:
            p.append(self.pkt(CIP, SIP, self.sport, 88, self.cseq, self.cack,
                              HDR4, flags="PA", dt=0.0001))
            self.cseq += 4
            p.append(self.pkt(SIP, CIP, 88, self.sport, self.sseq, self.cseq,
                              flags="A", dt=0.058, win=8192))
            self.sack = self.cseq
            p.append(self.pkt(CIP, SIP, self.sport, 88, self.cseq, self.cack,
                              BODY181, flags="PA", dt=0.0001))
            self.cseq += 181
        else:
            p.append(self.pkt(CIP, SIP, self.sport, 88, self.cseq, self.cack,
                              HDR4 + BODY181, flags="PA", dt=0.0001))
            self.cseq += 185
        return p

    def response_and_close(self):
        p = []
        p.append(self.pkt(SIP, CIP, 88, self.sport, self.sseq, self.cseq,
                          ERR207, flags="PA", dt=0.0005, win=8192))
        self.sseq += 207
        self.sack = self.sseq
        p.append(self.pkt(CIP, SIP, self.sport, 88, self.cseq, self.sack,
                          flags="A", dt=0.0001))
        p.append(self.pkt(CIP, SIP, self.sport, 88, self.cseq, self.sack,
                          flags="FA", dt=0.0001))
        self.cseq += 1
        p.append(self.pkt(SIP, CIP, 88, self.sport, self.sseq, self.cseq,
                          flags="A", dt=0.0004, win=8192))
        p.append(self.pkt(SIP, CIP, 88, self.sport, self.sseq, self.cseq,
                          flags="RA", dt=0.0004, win=0))
        return p


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "input.pcap"
    pkts = []
    f1 = TcpFlow(40001, BASE_T)
    pkts += f1.handshake() + f1.request(HDR4 + BODY181, split=True) + \
            f1.response_and_close()
    f2 = TcpFlow(40002, BASE_T + 1.0)
    pkts += f2.handshake() + f2.request(HDR4 + BODY181, split=False) + \
            f2.response_and_close()
    wrpcap(out, pkts)
    print(f"wrote {len(pkts)} packets to {out}")


if __name__ == "__main__":
    main()
