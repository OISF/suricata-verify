# eth3 第 49 条 TCP 流的双向 MMS 回归

验证从已建立的连接中途开始采集时，分片报告和随后的 Read 响应均能进入 EVE。首个业务报文是服务端发送的 InformationReport。其 10 个 TPKT 共占 9,895 字节，第 16 帧才收到 COTP 结束分片。客户端的首个 Read 请求位于抽取文件第 1,126 帧。

| 核验项 | 预期 |
|---|---:|
| 单流双向总帧数 | 4,641 |
| 发往客户端 / 发往服务端 | 2,245 / 2,396 |
| InformationReport | 1,356 |
| Read 请求 / 响应 | 252 / 252 |
| MMS 事务及对应 EVE 记录 | 1,860 |

`check.py` 还要求每个 Read 调用号各有一个请求和一个响应。按 TShark 的独立结果比对调用号集合和全部报告，防止重复记录掩盖缺失。报告摘要逐行使用 UTF-8 编码的报告标识、毫秒精度的 UTC 设备时间（ISO 8601 格式，无时区后缀）、十进制结果数，列间用制表符，每行保留 LF。按完整字符串排序后连接，取 SHA-256。调用号按十进制字符串加 LF 进行同样处理。保留全部出现次数。

## 在受控环境提取原始输入

现场文件含原始地址和业务数据。`input.pcap` 已在此目录内设置 Git 忽略。没有文件时框架会跳过本用例。需要无现场数据的回归可运行[对应合成用例](../mms-midstream-fragmented-report/README.md)。

在本目录执行以下命令，`PCAP` 指向未调序的连续 `eth3.pcap`。流号取自 TShark 3.6.2，仅对该输入有效。使用临时文件并校验完整摘要后再落盘，避免回放仍在写入的抓包。抽取后只有一个连接，流号通常变为 0。

```bash
set -euo pipefail
umask 077
: "${PCAP:?set PCAP to the continuous eth3.pcap}"
echo "1bab11fff156a59a60bd858da09ed723837b3e67eb96fdc563ab9a19167e42c2  $PCAP" | sha256sum -c -
tmp=$(mktemp .stream49.XXXXXXXX)
trap 'rm -f "$tmp"' EXIT
tshark -n --disable-protocol goose -o tcp.check_checksum:TRUE \
  -r "$PCAP" -Y 'tcp.stream == 49' -F pcap -w "$tmp"
echo "ca81c2ac424480c8c2706e15df82eee591ec235fd531bdef2230022fbf06db16  $tmp" | sha256sum -c -
mv "$tmp" input.pcap
```

## 运行

在有 `src/suricata`、`etc/schema.json` 和 `suricata.yaml` 的 Suricata 构建根目录运行。框架会优先用 suricata-verify 根目录的 YAML，两个用例均显式启用 TCP 校验、中途接管及报告日志。

```bash
V=/home/work/suricata-verify
out=$(mktemp -d)
"$V/run.py" --testdir "$V/tests-industrial" --outdir "$out" \
  --skip-unix-socket -j 2 --exact mms-midstream-eth3-stream49 mms-midstream-fragmented-report
```

确认两个用例都实际执行。原有 8 KiB 探测上限的构建在这里仅输出 252 条请求，测试应失败。通过条件是全部预期记录和配对都正确。失败时查看 `$out/mms-midstream-eth3-stream49/output/eve.json`、`cmdline` 和 `suricata.log`。
