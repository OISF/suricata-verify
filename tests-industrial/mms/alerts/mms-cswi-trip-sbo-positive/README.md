# Description

CSWI 分闸正例：同流 `SBOw(false)` → `Oper(false)`。

期望仅 SID `9000010` 告警；`9000009`/`9000011` 为 flowbits 辅助（noalert），告警计数为 0。

# PCAP

在 suricata-verify 根目录运行以下命令（需要 Scapy），重建本用例的 `input.pcap`。

```bash
python3 util/generate_mms_cswi_trip_pcaps.py --case sbo-positive
```

生成器在临时目录构造原始样本，再调用[协商补全脚本](../../../../util/complete_mms_control_pcaps.py)补齐第 8、10 帧的 MMS 协商明细，后续业务载荷保持不变。
加 `-o <目录>` 可将结果写到指定目录下的 `mms-cswi-trip-sbo-positive/input.pcap`。

# Run

```bash
../suricata-verify/run.py --testdir ../suricata-verify/tests-industrial \
  mms-cswi-trip-sbo-positive --exact --debug-failed
```
