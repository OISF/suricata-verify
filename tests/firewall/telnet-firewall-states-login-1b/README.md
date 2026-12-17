The login phase walk of telnet-firewall-states-login with the same
exchange sent one byte per segment. The phases are the same ones,
opened on the same bytes: a segment boundary opens no phase, so the
result phase opens on the segment that ends the result line. An
inspection walks every phase up to the current one, so request_login
alerts twice (packets 20 and 28) where the line-mode capture alerts
once; the other hooks reach the same totals over more packets.

  pcap: ../../telnet/telnet-14b/telnet.pcap
