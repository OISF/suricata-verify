Description
===========
Test that the frames the MQTT parser cuts from a message are owned by the
transaction that message created or updated (Redmine #5640).

MQTT is a frame-first parser: the fixed header, and with it the message type
and packet id, is parsed before the transaction is picked, so the frames are
created in the flow container and moved to the transaction once
`handle_msg()` has run. The owner is the transaction `handle_msg()` took the
message with: the one it pushed, or the existing one it matched by packet id.
MQTT resolves transactions by id (`mqtt_state_get_tx()` compares against
`tx_id + 1`) and drops them from the middle of the list, so the id and not the
list position is what the frames carry.

The capture is a session with two UNSUBSCRIBE messages pipelined into one
packet, which makes three things checkable at once:

* every message frame names a transaction, and none is left in the flow
  container,
* the two messages of one packet are told apart, each with its own stream
  offsets. Before this model the header and data frames of every message
  after the first were cut from the start of the stream slice, so both
  messages of a packet aliased onto the same bytes,
* the response of each message lands in the transaction of its request, in
  the other direction container.

PCAP
====
PCAP comes from the suricata-verify test mqtt5-unsub-userpass.
