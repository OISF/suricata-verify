Tests a PE whose header starts past 64 KiB. far.exe is the PE from
`../windows-pe-import` with its PE header moved to file offset 0x11000
(69632) behind a padded DOS stub, as the Windows loader allows. exec.windows
matches it, its header fields and its import table, and EVE logs its
pe_offset. `gen_pcap.py` builds `input.pcap`.
