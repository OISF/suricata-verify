# Description

第 12 帧是调用号为 `1` 的 Read 请求，变量范围为 `vmd_specific`，变量名为 `$MSG$1$$`。样本没有 Read 响应，第 14 帧为 Conclude 请求。

用例不加载规则。预期能解析 Initiate 请求和响应，不产生 `malformed_data` 或缺少 `pdu_type` 的 MMS 事件。

# PCAP

原始样本为 `suricata-verify` 提交 `6dc12ff` 中本目录的 `input.pcap`，历史来源是 `/home/work/pcaps_dataset/mms/mms-readRequest.pcap`。

原样本与 [mms-expect-gva-basic](../mms-expect-gva-basic/README.md) 的第 8 帧协商请求载荷相同。当前样本使用该参考用例第 10 帧的 TCP 载荷替换原有的异常协商响应。载荷增加 15 字节，已相应调整后续 TCP 序号、确认号和校验和。其他帧的 TCP 载荷和所有时间戳均保持不变。

# Run

```bash
../suricata-verify/run.py --testdir ../suricata-verify/tests-industrial \
  mms-read-request --exact --debug-failed
```
