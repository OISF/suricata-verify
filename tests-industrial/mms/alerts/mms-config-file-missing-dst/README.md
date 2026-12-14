# Description

第 12 帧的 ObtainFile 请求（调用号 `206`）包含源路径 `IED1LD0/config.cid`，故意省略了必填的目标路径。Suricata 应记录一条不含 `file_destination_name` 的请求事件，且不触发 SID `9000013` 和 `9000014`。

规则复制自 `/home/work/suricata-8.0.4-study/examples/rules/mms-config-file-transfer.rules.example`。客户端是 10.10.10.1，IED 是 10.10.10.2。

# PCAP

原始抓包由 `python3 tools/mms_generate/generate_mms_file_transfer_pcaps.py --case all` 生成，来源文件是 `iec61850_mms_file_config_missing_dst.pcap`。

修订后的 `input.pcap` 保留第 12 帧的原始请求，仅修改以下两帧并重算其 TCP 校验和。全部 19 帧的长度和时间戳均保持不变。

- 第 10 帧在 `servicesSupportedCalled` 中声明支持 ObtainFile（位 46）。
- 第 14 帧对调用号 `206` 的不完整请求返回 RejectPDU，拒绝原因为 `confirmed-requestPDU: invalid-argument (4)`。

# Run

```bash
../suricata-verify/run.py --testdir ../suricata-verify/tests-industrial \
  mms-config-file-missing-dst --exact --debug-failed
```
