Ticket #9424, rejected segments: segments the stream engine rejects as out of
window must not count towards the bound on undecided data.

The client sprays segments far beyond the receive window, none of which the
server can accept, and then sends a one byte request prefix that stays inside
the window. If the rejected spray is counted as carried, protocol detection
gives up on a flow that carried one byte, which disables app-layer parsing and
rule matching for it. The carrier must keep accepting.

Expected result: no default policy drops and no failed flow.
