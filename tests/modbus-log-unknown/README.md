# Description

Modbus function, exception, diagnostic subfunction and MEI type codes that
have no name are logged as `unknown-<value>`.

- tid 1: Read Coils, named
- tid 2: function 100, error response with exception code 12
- tid 3: function 44, error response with exception code 1
- tid 4: Diagnostics, subfunction 5
- tid 5: Diagnostics, subfunction 22
- tid 6: MEI, type 15, error response with exception code 1

`function_code` is logged without the error bit, so an error response has the
same `function_code` as its request.

## PCAP

Generated with `create-pcap.py` (Scapy).

## Ticket

https://redmine.openinfosecfoundation.org/issues/9458
