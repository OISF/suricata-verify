# read-result-limit

响应编码了 257 项，保留前 256 项。`original_count` 记录源端达到解析上限时的读数 256。

使用 [generate_mms_service_pcaps.py](../../../../util/generate_mms_service_pcaps.py) 的 `field_coverage()` 离线生成，复用 [mms-expect-named-list](../mms-expect-named-list/) 的协商模板。两端使用文档保留地址。
