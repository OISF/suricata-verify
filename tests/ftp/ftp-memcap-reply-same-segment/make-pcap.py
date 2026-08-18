#!/usr/bin/env python3
"""Generate FTP traffic where a preliminary reply too large for the FTP
memcap and the final reply arrive in one segment."""

from pathlib import Path

from scapy.all import Ether, IP, TCP, Raw, wrpcap

CLIENT = "192.0.2.1"
SERVER = "192.0.2.2"
CLIENT_MAC = "02:00:00:00:00:01"
SERVER_MAC = "02:00:00:00:00:02"
SPORT = 49152
DPORT = 21


class Session:
    def __init__(self):
        self.cseq = 1000
        self.sseq = 9000
        self.packets = []

    def _add(self, from_client, flags, payload=b""):
        if from_client:
            pkt = Ether(src=CLIENT_MAC, dst=SERVER_MAC) / IP(src=CLIENT, dst=SERVER)
            pkt /= TCP(sport=SPORT, dport=DPORT, seq=self.cseq, ack=self.sseq, flags=flags)
        else:
            pkt = Ether(src=SERVER_MAC, dst=CLIENT_MAC) / IP(src=SERVER, dst=CLIENT)
            pkt /= TCP(sport=DPORT, dport=SPORT, seq=self.sseq, ack=self.cseq, flags=flags)
        if payload:
            pkt /= Raw(payload)
        pkt.time = len(self.packets) / 1000
        self.packets.append(pkt)
        if from_client:
            self.cseq += len(payload) + (1 if "S" in flags or "F" in flags else 0)
        else:
            self.sseq += len(payload) + (1 if "S" in flags or "F" in flags else 0)

    def handshake(self):
        self._add(True, "S")
        self._add(False, "SA")
        self._add(True, "A")

    def client(self, payload):
        """Send a request; the server ACKs it."""
        self._add(True, "PA", payload)
        self._add(False, "A")

    def server(self, payload):
        """Send a reply segment; the client ACKs it before anything else is sent."""
        self._add(False, "PA", payload)
        self._add(True, "A")

    def close(self):
        self._add(True, "FA")
        self._add(False, "FA")
        self._add(True, "A")

    def write(self, name):
        wrpcap(str(Path(__file__).with_name(name)), self.packets)


def main():
    s = Session()
    s.handshake()
    s.server(b"220 (Ftp Server)\r\n")
    s.client(b"USER user\r\n")
    s.server(b"331 Password required.\r\n")
    s.client(b"PASS password\r\n")
    s.server(b"230 Login successful.\r\n")
    s.client(b"PASV\r\n")
    s.server(b"227 Entering Passive Mode (192,0,2,2,4,1).\r\n")
    s.client(b"RETR file.txt\r\n")
    # A 3006 byte 150 and the 226 that follows it, in one segment.
    s.server(b"150 " + b"P" * 3000 + b"\r\n" + b"226 Transfer complete.\r\n")
    s.client(b"QUIT\r\n")
    s.server(b"221 Goodbye.\r\n")
    s.close()
    s.write("input.pcap")


if __name__ == "__main__":
    main()
