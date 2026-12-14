# 两段域下载

客户端发起向 IED 的域 `IED1LD0` 下载。IED 随后请求两个分段，再请求结束下载。客户端在第 18 和 22 帧的响应中向 IED 发送共 32 字节的数据。

| 帧（请求 / 响应） | 调用号 | 请求方 | 预期 |
|---|---:|---|---|
| 12 / 14 | 301 | 客户端 | 开始下载，能力列表仅含 `firmware`，`domain_sharable=false` |
| 16 / 18 | 302 | IED | 首段 16 字节，`domain_more_follows=true` |
| 20 / 22 | 303 | IED | 末段 16 字节，`domain_more_follows=false` |
| 24 / 26 | 304 | IED | 结束同一域的下载 |

Suricata 的 `direction` 表示 TCP 流向，`pdu_type` 表示 MMS 报文类型。调用号 302–304 的请求由 IED 发出，匹配 `direction=response` 和 `pdu_type=confirmed_request`。客户端的响应匹配 `direction=request` 和 `pdu_type=confirmed_response`。

## 样本来源与修订

`input.pcap` 是模拟样本 `pcaps_dataset/iec61850-mms/simulated/services/firmware-download-to-ied/download_sequence_two_segments.pcap` 的修订副本。

- 第 8 帧由客户端声明支持响应分段和结束下载（位 27、28），第 10 帧由 IED 声明支持响应开始下载（位 26）。
- 第 14 和 26 帧的 NULL 成功响应使用 BER 原始类型编码。
- 第 16–27 帧调整 IP 和 TCP 方向，同步更新 TCP 序号、确认号和校验和。保留全部 31 帧的时间戳、长度、调用号及两段数据。

原件 SHA-256 为 `bbb475ce8a143ea74d3b0ab702c45e8f9f119353328a469162fb2e9c069d5bd3`。

修订副本 SHA-256 为 `7136755ac16507f8057b91e86f48a33677ed74911fb3f7bd900607a75f592c2b`。
