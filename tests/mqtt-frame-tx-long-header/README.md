Description
===========
Test that the MQTT header and data frames are cut with the message's own fixed
header length, and stay with the message they were cut from (Redmine #5640).

MQTT encodes how long a message is in a variable-length integer: one byte below
128, and one more byte for every seven further bits. So the fixed header - the
control byte plus that integer - is 2 bytes only for a short message; a PUBLISH
carrying more than 127 bytes has a 3, 4 or 5 byte fixed header. This capture
sends a PUBLISH with a remaining length of 203, whose fixed header is
`30 cb 01`, immediately followed in the same packet by a PUBLISH with a
remaining length of 5 and a 2-byte header.

That exercises both halves of how the frames are cut:

* the header frame is the whole fixed header and the data frame begins where
  the integer ends - a parser that assumed two bytes would cut a header frame
  ending in the middle of the varint and a data frame starting on its last
  byte, which is what sids 2 and 4 ask for and which must not fire,
* the two messages of one packet keep their own bytes and their own
  transactions: tx 1 gets offsets 18/21 and tx 2 gets 224/226.

sid 7 mixes a transaction keyword (`mqtt.publish.topic` for topic `t`) with a
frame of the same transaction, and sids 8 and 9 pair the keyword of one message
with a frame of the other, which must not fire.

The capture is written by `gen_pcap.py` (scapy).
