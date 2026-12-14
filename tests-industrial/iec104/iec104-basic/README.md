# Description

启用校验和检查，不加载规则。147 个包应产生 6 条 `app_proto: iec104` 的流记录和
52 条 IEC 60870-5-104 事务日志（I 帧 19、S 帧 17、U 帧 16）。
前 5 条流各有一个 N(R) 为 0 的 S 帧，所有流都不应产生 IEC104 应用层异常。

# PCAP

`input.pcap` 是基于 `/home/work/pcaps_dataset/iec104/iec60780-5-104.pcap`
制作的回归样本。上游文件名写作 `iec60780`。

原包前 5 条流包含无效前缀和不完整的 APDU。TShark 3.6.2 在第 11、16、18、23、
25、41、58、83、96 帧标记畸形。Suricata 8.0.4 每条流首次解析失败时都记录了
`malformed_apci`，错误事务的默认类型恰好也是 S，因此仅检查帧数会漏掉此问题。

修订版保留原包的时间戳、端点、方向和 TCP 连接边界。前 5 条流按原有 EVE 事务顺序
重组有效的 STARTDT、TESTFR 和 S 帧，去除解析中断后的 5 对额外 TESTFR，
将 5 个默认 S 事务替换为真实的 S 帧。部分 APDU 跨多个 TCP 段，事务完成的包号
随之改变。第 6 条流（第 101–147 包）仅重算 TCP 校验和，应用数据逐字节保留。
本样本用于协议解析与重组测试，分段间隔不用于验证协议定时器。

| 文件 | SHA-256 |
| --- | --- |
| 上游原包 | `292c18a8765db3b1bcaa9bd0b8455e4e61b8366cc5910a7363b7381eb11441b8` |
| 当前样本 | `a845c86b531f88ea93faa7506fdaffd91586548917ed8c74c805cfa82d4ae708` |

# Run

```bash
../suricata-verify/run.py --testdir ../suricata-verify/tests-industrial \
  iec104-basic --exact --debug-failed
```

在用例目录执行以下命令应正常退出且没有匹配帧。

```bash
tshark -n -2 -r input.pcap -o ip.check_checksum:TRUE -o tcp.check_checksum:TRUE \
  -Y '_ws.malformed || iec60870_104.data || tcp.analysis.flags || ip.checksum.status == 0 || tcp.checksum.status == 0' \
  -T fields -e frame.number -e _ws.expert.message
```
