# GetNameList 最小请求样本

不加载规则。预期输出 6 条 MMS 事件，无 `malformed_data`。

| 帧 | 预期结果 |
| --- | --- |
| 8、10 | 各 1 条 `initiate_request` 和 `initiate_response` |
| 12 | 调用号 0 的 `get_name_list` 请求，查询 `vmd_specific` 范围内的 `named_variable` |
| 14、18 | 两条 `confirmed_response` 都只有调用号 0，服务为 `unknown` |
| 16 | 1 条 `conclude_request` |

本例不验证返回的名称列表。第 14、18 帧没有服务内容，不能据此推断请求成功。

## 样本来源与修正

历史样本复制自 `/home/work/pcaps_dataset/mms/iec61850_get_name_list.pcap`。
本例以 suricata-verify 提交 `9fcb11f3` 中本目录的 `input.pcap` 为基础。
仅修正第 10 帧的 Session ACCEPT 头并重算该帧的 TCP 校验和。
所有帧的长度、时间戳和原有 MMS 数据均保留。

根据 [ITU-T X.225 §8.2.5 及 §8.3.4 表 14](https://www.itu.int/rec/T-REC-X.225-199511-I/en)，以下偏移从 Session 的 SI 字节开始，以 0 为起点。

| 字节偏移 | 原值 | 修正值 | 含义 |
| --- | --- | --- | --- |
| 1 | `89` | `88` | ACCEPT 参数区实际为 136 字节 |
| 7 | `06` | `16` | Version Number 参数标识为十进制 22，版本值仍为 2 |
| 15 | `00` | `7a` | User Data 参数内有 122 字节 |

原始异常用例可从提交 `9fcb11f3` 的同一目录同时取回 `input.pcap` 和 `test.yaml`。
其断言为 1 条 `malformed_data` 且无 `initiate_response`。

## 运行

在已编译的 Suricata 源码根目录执行，假设两个仓库同级。

```bash
../suricata-verify/run.py --testdir ../suricata-verify/tests-industrial/mms \
  mms-expect-get-name-list --exact --debug-failed --skip-unix-socket
```
