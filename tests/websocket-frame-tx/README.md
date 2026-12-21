Websocket message frames owned by the transaction (tx-child model).

Pins the tx-known migration class for WEBSOCKET: `websocket.header`,
`websocket.pdu` and `websocket.data` are created in the frames container of the
transaction their message belongs to, so a rule mixing a `websocket.` keyword
with a frame part is evaluated by the transaction pass. It also pins the tx id
stored with the frames: the transaction pass hands the frame API the 0-based tx
id, where the pre-migration code annotated them with the parser's 1-based id,
which named the next transaction. The generic `websocket.stream` frame is not
created from a tx and stays in the flow container.

Needs the frames-as-tx-children engine change (Redmine #5640, Suricata 9
dev). Traffic is `tests/websocket/basic_websockets.pcap` (HTTP upgrade, then
websocket messages).
