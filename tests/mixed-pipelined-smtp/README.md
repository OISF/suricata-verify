# mixed-pipelined-smtp

Pins per-frame buffer lifetime for mixed rules: the frame part of this
rule targets two `command_line` frames of the same transaction within
one inspection pass. Frame buffers are only filled on first use, so
without a reset of the rule's frame buffer lists between targeted
frames (engine `InspectionBufferCleanupMulti()`), the second targeted
frame would be inspected against the first frame's cached bytes.

The pcap pipelines `MAIL FROM` and `RCPT TO` in one segment, so both
command line frames exist at the first visit of the transaction.

Expected: one alert, matching the second command line frame.
