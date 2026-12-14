# Description

验证 `GetVariableAccessAttributes` 的成功请求和响应。调用号为 `0`，请求的 scope 为 `vmd_specific`，变量名为 `mu`。响应的类型为 `boolean`，`mms_deletable` 为 `false`。预期产生 0 条 `malformed_data`。用例不加载规则。

# PCAP

`input.pcap` 源自 `pcaps_dataset` 仓库提交 `5b2bb91` 中的 `iec61850-mms/iec61850_get_variable_access_attributes.pcap`。

- 第 6 帧的 COTP 连接确认将目的引用从 `0x1801` 修正为第 4 帧连接请求的源引用 `0x0006`，并重算该帧的 TCP 校验和。服务端源引用仍为 `0x0004`。
- 本仓库提交 `300a5450` 已分别修正第 10、14、18 帧的会话建立响应、变量属性响应和会话结束响应。会话协商参数和变量属性是合成测试值。

数据集提交 `873e04a` 中的 `iec61850-mms/simulated/services/enumeration/get_variable_access_attributes_request_response.pcap` 将变量 `mu` 的类型设为 32 位整数，直接替换会使本用例的布尔类型断言失败。

# Run

```bash
../suricata-verify/run.py --testdir ../suricata-verify/tests-industrial \
  mms-expect-gva-basic --exact --debug-failed
```
