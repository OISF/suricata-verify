## Purpose

Simulated-IPS replay for accepted `RSET` or `EHLO` followed by a refused `HELO`, with the
rest of the new message arriving after the replies. The control uses accepted `RSET` alone;
the other cases cover a second BDAT chunk, plain `DATA`, and EHLO/HELO in one flight. Every
case must inspect `two.bin` and log sender `carol` on the new transaction.

Run `python3 writepcap.py input.pcap` to regenerate the capture byte-identically.
