# 首条报告跨多个 COTP 分片的 MMS 中途接管

使用合成地址和业务值。23 帧含 10 个服务端 COTP 数据分片及其 ACK、一对 Read 请求与响应及最终 ACK。首条报告共 9,895 TCP 载荷字节，和[现场单流用例](../mms-midstream-eth3-stream49/README.md)的首条报告等长。捕获从已建立的连接中途开始，样本不含三次握手。所有 TCP 校验和有效。

断言一条名为 `FixtureReport` 的报告，以及调用号为 7 的 Read 请求和对应响应。请求读取 `FixtureList`，结果为 7。检查方向、端口、字段、收发包数和事务总数。原有 8 KiB 探测上限的构建只记录请求。

从 suricata-verify 根目录用 Scapy 重建固定输入。可在临时目录另生成较短的对照文件，避免改变用例里的帧数预期。

```bash
python3 util/generate_mms_midstream_report.py
tmp=$(mktemp -d)
python3 util/generate_mms_midstream_report.py --size 7000 --output "$tmp/short.pcap"
```

从 Suricata 构建根目录单独运行，无需现场数据。

```bash
V=/home/work/suricata-verify
"$V/run.py" --testdir "$V/tests-industrial" --skip-unix-socket \
  --outdir "$(mktemp -d)" --exact mms-midstream-fragmented-report
```
