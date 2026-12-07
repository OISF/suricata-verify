# Test Description

Test the `flow.force-reuse` option, on and off, with a flow memcap that is
too low for the flows in the pcap.

- on: flows are taken from the hash to be reused for new ones
- off: no flow is reused, and packets that need a new flow count as
  `flow.memcap`

## PCAP

64 UDP flows of one packet each, generated with `gen-pcap.py`.

## Related issues

- Ticket https://redmine.openinfosecfoundation.org/issues/6293
