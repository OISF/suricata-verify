# Description

Check that with the app-layer error policy set to drop-packet, a packet
failing app-layer parsing is dropped and no rule alerts on it.

# PCAP

Created with `create_pcap.py` from the sip-body-frames capture: the SIP
response in packet 7, sent to server, has a header without a colon.
