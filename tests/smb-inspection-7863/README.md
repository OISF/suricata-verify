# Test Description

Test that inspection of SMB is performed on completion of every request/response
irrespective of the stream chunk size setting.

sids 2 and 3 cover the request side (DCERPC bind and request in WRITE
and IOCTL), sids 4 and 5 cover the response side (DCERPC bind_ack and
response in READ and IOCTL).

## PCAP

https://forum.suricata.io/t/applayer-and-flowbits-issues/5912

## Related issues

https://redmine.openinfosecfoundation.org/issues/7863
