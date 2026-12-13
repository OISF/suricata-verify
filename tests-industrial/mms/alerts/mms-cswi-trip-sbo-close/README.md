# Description

合闸反例：`SBOw(true)` → `Oper(true)`。规则只匹配 `boolean:false`，不应告 `9000010`。

# PCAP

使用[协商补全脚本](../../../../util/complete_mms_control_pcaps.py)补齐第 8、10 帧的 MMS 协商明细，后续业务载荷保持不变。

# Run

```bash
../suricata-verify/run.py --testdir ../suricata-verify/tests-industrial \
  mms-cswi-trip-sbo-close --exact --debug-failed
```
