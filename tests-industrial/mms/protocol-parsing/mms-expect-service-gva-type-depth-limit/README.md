# gva-type-depth-limit

同一连接完成两次调用，先解析 16 层数组，再核对 17 层触发的深度错误及类型树省略条件。

使用 [generate_mms_service_pcaps.py](../../../../util/generate_mms_service_pcaps.py) 的 `field_coverage()` 离线生成，复用 [mms-expect-named-list](../mms-expect-named-list/) 的协商模板。两端使用文档保留地址。
