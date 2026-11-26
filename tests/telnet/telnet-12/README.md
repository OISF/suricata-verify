Post-auth command transactions: one tx per client line after the
login. Same capture as telnet-01
(https://github.com/markofu/pcaps/blob/master/PracticalPacketAnalysis/ppa-capture-files/telnet.pcap);
pins the telnet eve records of the command transactions (request
line, capped response excerpt, response_len, truncation), the post-login
banner logged with the login exchange, and the frame-to-transaction
link: a frame rule on the ls -a command output alerts with the frame's
tx id and span length.
