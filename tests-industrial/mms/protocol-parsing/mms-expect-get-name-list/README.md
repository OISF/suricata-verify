# GetNameList 最小请求样本

不加载规则。预期输出 6 条 MMS 事件，无 `malformed_data`。

| 帧 | 预期结果 |
| --- | --- |
| 8、10 | 各 1 条 `initiate_request` 和 `initiate_response`，两者的 `version_number` 均为 1 |
| 12 | 调用号 0 的 `get_name_list` 请求，查询 `vmd_specific` 范围内的 `named_variable` |
| 14、18 | 两条 `confirmed_response` 都只有调用号 0，服务为 `unknown` |
| 16 | 1 条 `conclude_request` |

本例验证请求字段和解析器对缺失服务内容的处理。第 14、18 帧刻意保留相同的 `a1 03 02 01 00`，无法据此确认名称列表查询成功。第 18 帧也没有对第 16 帧的 Conclude 请求作出正常应答。

## 样本来源与修正

本仓库提交 `9fcb11f3` 中的原始样本与 `pcaps_dataset` 提交 `5b2bb91` 中的 `iec61850-mms/iec61850_get_name_list.pcap` 逐字节一致。数据集提交 `873e04a` 中的 `iec61850-mms/simulated/services/enumeration/get_name_list_request_response.pcap` 包含正常的名称列表和 Conclude 响应，直接替换会丢失两条 `unknown` 测试记录。

### 连接和协商

- 第 6 帧的 COTP 连接确认将目的引用从 `0x1801` 改为第 4 帧请求的源引用 `0x0006`。服务端源引用仍为 `0x0004`。
- 本例与 [变量属性用例](../mms-expect-gva-basic/README.md) 的第 8 帧 TCP 载荷相同，因此第 10 帧复用该用例的协商响应载荷。响应沿用正常模式，两个表示上下文均接受 `2.1.1`。合成的 MMS 协商值包括版本 1、双向并发数各 10，并声明支持 GetNameList 和 Conclude。

相较于提交 `1d4df7d4`，第 10 帧从 199 字节增至 214 字节。相关长度、后续 TCP 序号与确认号及校验和已同步更新。全部 20 帧的时间戳不变，只有第 6、10 帧的 TCP 载荷发生变化。

### 历史修订

提交 `1d4df7d4` 仅修正了第 10 帧的 Session ACCEPT 头及 TCP 校验和。下表记录该次修订，当前第 10 帧的长度已随协商响应更新。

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
