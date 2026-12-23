# MMS SBOw / Oper 同连接顺序

在 Suricata 源码树根目录运行 `tests/run_e2e_verify.sh mms-control-action-sbo-order- -j 4`。
框架将该源码树作为 `SRCDIR`，供检查脚本读取正式规则。回归直接读取固定输入，不需要 Scapy。

在 suricata-verify 根目录运行以下命令可重建 20 份合成抓包（需要 Scapy）。

```bash
python3 util/generate_mms_sbo_order_pcaps.py --case all
```

默认写入本目录下的各用例。加 `-o <目录>` 可在指定目录下生成同样的用例目录和 `input.pcap`。
生成器复用 [CSWI 分闸生成器](../../../../util/generate_mms_cswi_trip_pcaps.py)的报文构造函数。
顺序用例保留原始协商报文，只有旧分闸用例需要单独补全协商。

每个请求的 invoke ID 从 1 开始递增。用例中的 `--missing` 列出应报 9000033 的
调用号，`--trip` 列出应报 9000010 的调用号，省略表示该 SID 不告警。
同一 Write 的动作以逗号分隔。并行流的第 2 次请求在 B 上，其他请求在 A 上。
21、22 复用 17、19 的抓包并反序加载规则。

`combined.rules` 依次收录站点模板和原有分闸文件的 alert 行，
`reversed.rules` 逆序收录。检查脚本核对源码树中的规则和每次回放的 EVE，
包括无告警场景的请求。部署和判据见源码树的遥控回放指南。
