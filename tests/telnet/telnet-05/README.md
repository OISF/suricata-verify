Telnet max-tx overflow, seen through detection: with the telnet
max-tx limit set to 1, a completed login whose last server segment
also carries a re-login prompt. The prompt starts a new exchange
that overflows the limit; the parser drops it and the retained
transaction carries the too-many-transactions event, so the
app-layer-event rule alerts on the completed login (one alert per
direction).

  python3 craft.py telnet.pcap   # regenerates the capture
