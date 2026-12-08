# Bug #7612: Modbus Probing Parser Flow-Blinding Reproducer

Reproducer for [OISF Redmine #7612](https://redmine.openinfosecfoundation.org/issues/7612) demonstrating the client-side NIDS evasion vector:

- **Segment 0 (`12` bytes):** Sacrificial Modbus/TCP frame with non-zero MBAP `protocol_id = 0x0001` (`0009 0001 0006 01 03 0001 0001`).
- **Segment 1 (`24` bytes):** Valid (`protocol_id = 0x0000`) pipelined `FC 03 Read + FC 06 Write` (`000a 0000 0006 01 03 0001 0001` + `000b 0000 0006 01 06 0005 23e7`).

On unpatched Suricata 7.0.x, segment 0 causes `rs_modbus_probe` to return `ALPROTO_FAILED`, disabling Modbus app-layer inspection for the entire TCP flow (`0` `modbus` events, `0` alerts), while PLC stacks (`pymodbus`, `modbus_tk`) keep the TCP socket open and execute the trailing `FC 06` write.
