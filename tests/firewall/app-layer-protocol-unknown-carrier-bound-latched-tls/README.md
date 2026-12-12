Companion to ticket #9424: TLS framed data whose handshake never completes,
with a record header protocol detection does latch on.

The flow leaves app-layer-protocol:unknown early, so the bound on undecided
data does not apply to it: it is the ``tls`` term of the carrier list that
keeps it accepted. This test pins only that the latch happens and the app
layer owns the flow; how much such a flow may carry is the open half of
#9424 and is not decided here.
