# Description

CSWI 分闸正例：同流 `SBOw(false)` → `Oper(false)`。

期望仅 SID `9000010` 告警；`9000009`/`9000011` 为 flowbits 辅助（noalert），告警计数为 0。

# PCAP

原始样本生成命令

```bash
python3 tools/mms_generate/generate_mms_cswi_trip_pcaps.py --case sbo-positive
```

原始样本路径为 `pcap/generated_mms_cswi_trip/iec61850_mms_cswi_trip_sbo_positive.pcap`。

使用[协商补全脚本](../../../../util/complete_mms_control_pcaps.py)补齐第 8、10 帧的 MMS 协商明细，后续业务载荷保持不变。

# Run

```bash
../suricata-verify/run.py --testdir ../suricata-verify/tests-industrial \
  mms-cswi-trip-sbo-positive --exact --debug-failed
```
