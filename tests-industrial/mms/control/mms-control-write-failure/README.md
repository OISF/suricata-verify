# Description

操作失败：请求仍有控制对象，响应 write_results.success 为 false。 不加载规则，不检查告警。

# PCAP

原始样本由 `python3 tools/mms_generate/generate_mms_control_write_pcaps.py --case all` 生成，来源文件是 `iec61850_mms_control_failure.pcap`。

使用[协商补全脚本](../../../../util/complete_mms_control_pcaps.py)补齐第 8、10 帧的 MMS 协商明细，后续业务载荷保持不变。

# Run

```bash
../suricata-verify/run.py --testdir ../suricata-verify/tests-industrial \
  mms-control-write-failure --exact --debug-failed
```
