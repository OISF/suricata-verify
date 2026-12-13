# Description

CSWI 分闸反例：`SBOw(false)` → `Cancel` → `Oper(false)`。Cancel 清 flowbit，后续 Oper 不应触发 `9000010`。

# PCAP

原始样本生成命令

```bash
python3 tools/mms_generate/generate_mms_cswi_trip_pcaps.py --case sbo-cancel-oper
```

使用[协商补全脚本](../../../../util/complete_mms_control_pcaps.py)补齐第 8、10 帧的 MMS 协商明细，后续业务载荷保持不变。

# Run

```bash
../suricata-verify/run.py --testdir ../suricata-verify/tests-industrial \
  mms-cswi-trip-sbo-cancel-oper --exact --debug-failed
```
