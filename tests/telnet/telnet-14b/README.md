Telnet login sent one byte per segment, in both directions: the login
prompt is split right after its colon, where a `login:` match could be a
word instead. This pins that segmentation cannot decide what the parser
recognises: the record carries the password prompt line as it does in
line mode (telnet-14), and each prompt closes its own data frame.

  python3 craft.py telnet.pcap   # regenerates the capture
