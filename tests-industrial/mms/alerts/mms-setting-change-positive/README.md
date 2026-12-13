# Description

保护定值正例：EditSG → PTOC `$SE$` setVal → CnfEdit=TRUE。仅 SID `9000022` 告警。

# PCAP

原始样本生成命令

```bash
python3 tools/mms_generate/generate_mms_setting_change_pcaps.py --case positive
```

使用[协商补全脚本](../../../../util/complete_mms_control_pcaps.py)补齐第 8、10 帧的 MMS 协商明细，后续业务载荷保持不变。

# Run

```bash
../suricata-verify/run.py --testdir ../suricata-verify/tests-industrial \
  mms-setting-change-positive --exact --debug-failed
```
