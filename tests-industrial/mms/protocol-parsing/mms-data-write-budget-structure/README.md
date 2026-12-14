# mms-data-write-budget-structure

本用例验证 MMS Data 节点预算，包含完整的 TCP、COTP、ACSE/MMS 协商及配对的请求和响应。

双向 TCP 段的载荷均不超过 1,024 字节，一个 TPKT 可以跨多个 TCP 段。COTP 连接请求和确认均省略 TPDU 大小参数，采用 [RFC 1006 第 6 节](https://www.rfc-editor.org/rfc/rfc1006.html#section-6) 规定的默认上限 65,531 字节。

## 固定验收

- invoke 100，方向 request，参数 `{"sent_leaves": 4095, "retained_leaves": 4095, "unknown_every": 257}`；各树节点数 `[4096]`。
- invoke 101，方向 request，参数 `{"sent_leaves": 4096, "retained_leaves": 4095, "unknown_every": 257}`；各树节点数 `[4096]`。

expected.json 明确记录每个节点的类型、index、值、children 和截断状态。预算含根、空容器和 Unknown；每棵顶层树独立。
预算边界中的合法 objId（1.0.9506.1.1）预期输出 Unknown；不得产生 MMS malformed_data。
所有输入 BER 均合法。

## 重建与执行

从 Suricata 构建根目录运行：

```bash
../suricata-verify/run.py --testdir ../suricata-verify/tests-industrial mms-data-write-budget-structure --exact --debug-failed
```

生成器仅写 input.pcap 和 expected.json。test.yaml 检查消息元数据，util/check_mms_data_budget.py 递归检查全部树，按服务、方向和 invoke ID 唯一定位。仅跳过尚不支持 MMS 扩展对象的通用 schema。
