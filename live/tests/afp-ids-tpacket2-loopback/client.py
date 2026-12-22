import socket
import time

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
r = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
r.bind(("127.0.0.1", 4444))
for i in range(5000):
    s.sendto(b"HELLO", ("127.0.0.1", 4444))
    if i % 10 == 0:
        time.sleep(0.005)
