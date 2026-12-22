# dtls-flight-split

A DTLS 1.2 flight split into one record per datagram.

Hellos, a Certificate, a cleartext application data record before the epoch switch, the CCS, and protected records (epoch 1) on both sides of the switch. Every cleartext datagram is framed and logged - including the application data record between the hellos and the CCS, by its record type - and the epoch 1 records produce no transactions and no anomalies: the parser stays alive across the switch, and the epoch based switch rules hold.

Capture: `python3 ../dtls-basics/gen_pcap.py flight-split input.pcap`.
