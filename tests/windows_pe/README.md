# Windows PE Detection Tests

Verification tests for the `exec.windows` detection keyword, which identifies
and inspects Windows Portable Executable (PE) files in network traffic.

## Keyword Options

The `exec.windows` keyword supports the following options, each covered by one
or more test directories below:

| Option              | Test Directory                  | Description                          |
|---------------------|---------------------------------|--------------------------------------|
| `arch` (gated)      | `windows-pe-basic`              | `arch x86` behind a file.data gate on five PEs |
| `arch`              | `windows-pe-machine-type`       | COFF machine type (x86, x86_64, arm)|
| `sections`          | `windows-pe-sections`           | Number of sections                   |
| `size`              | `windows-pe-size`               | SizeOfImage field                    |
| `entry_point`       | `windows-pe-entry-point`        | Entry point RVA                      |
| `subsystem`         | `windows-pe-subsystem`          | Subsystem ID (GUI, Console, etc.)    |
| `characteristics`   | `windows-pe-characteristics`    | COFF characteristics bitmask         |
| `dll_characteristics`| `windows-pe-dll-characteristics`| DLL characteristics bitmask         |
| `pe_type`           | `windows-pe-pe-type`            | PE32 vs PE32+ (PE64)                 |
| `timestamp`         | `windows-pe-timestamp`          | TimeDateStamp from COFF header       |
| `checksum`          | `windows-pe-checksum`           | Checksum from Optional header        |
| `size_of_headers`   | `windows-pe-size-of-headers`    | SizeOfHeaders from Optional header   |
| `num_imports`       | `windows-pe-num-imports`        | Number of imported DLLs              |
| `num_exports`       | `windows-pe-num-exports`        | Number of exported functions         |
| `section_name`      | `windows-pe-section-name`       | Match a section by name              |
| `section_wx`        | `windows-pe-section-wx`         | Detect Write+Execute sections        |
| `export_name`       | `windows-pe-export-name`        | PE export directory DLL name         |
| *(DLL import)*      | `windows-pe-import`             | Match imported DLL names             |
| `signature`/`cert_*`| `windows-pe-signature`          | Authenticode signing-certificate identity |
| `cert_*` (chain)    | `windows-pe-multicert`          | Signer (leaf) resolution in a cert chain |
| `cert_*` (large)    | `windows-pe-large-signed`       | Buffering config for large signed files |
| `file_version`      | `windows-pe-file-version`       | FileVersion from the VERSIONINFO resource |
| `version_info`      | `windows-pe-version-info`       | VERSIONINFO StringFileInfo strings (substring/regex) |
| *(combined)*        | `windows-pe-combined`           | Multiple options in one keyword      |
| *(combined)*        | `windows-pe-new-fields-combined`| Combined new-field checks            |
| *(bare keyword)*    | `windows-pe-valid`              | Match a 1024-byte PE32 file          |
| *(bare keyword)*    | `windows-pe-minimal`            | Match a 512-byte PE32 file           |
| *(bare keyword)*    | `windows-pe-boundary`           | Match a PE with minimum headers      |
| *(bare keyword)*    | `windows-pe-no-mz`              | No match without the MZ header       |
| *(bare keyword)*    | `windows-pe-no-pe-sig`          | No match without the PE signature    |
| *(bare keyword)*    | `windows-pe-too-small`          | No match on a 32-byte file           |
| *(logging)*         | `windows-pe-header-only-logging`| Import/export counts from a header-only rule |
| *(logging)*         | `windows-pe-log-without-rule`   | Logging when no exec.windows rule ran |
| `num_imports`/`num_exports` | `windows-pe-tables-past-data` | Counts whose table is past the data Suricata keeps |
| *(logging)*         | `windows-pe-no-executable-log`  | `executable: no` in the eve files output |
| *(logging)*         | `windows-pe-no-executable-log-alert` | `executable: no` in the eve alert output |
| *(logging)*         | `windows-pe-log-no-hold`        | Logging alone does not keep the start of a file |
| *(logging)*         | `windows-pe-hold-with-rule`     | A loaded rule keeps the start of a file for its tables |
| *(file-store)*      | `windows-pe-filestore-executable` | The executable object in file-store fileinfo records |
| *(file-store)*      | `windows-pe-filestore-no-executable` | `executable: no` in the file-store output |
| *(logging)*         | `windows-pe-header-only-file-version`| FileVersion from a header-only rule |
| *(no file.data)*    | `windows-pe-ungated`            | Rules inspected while the file arrives |
| *(SMB2)*            | `windows-pe-smb2`               | Options on a PE copied over SMB2 |
| *(SMB1)*            | `windows-pe-smb1`               | Options on two PEs copied over SMB1 |
| *(FTP-DATA)*        | `windows-pe-ftp-data`           | Options on a PE sent over FTP-DATA |
| *(SMTP)*            | `windows-pe-smtp`               | Options on a PE attached to an email |
| *(SMB2, no logging)*| `windows-pe-smb2-no-executable-log` | DLL filter with the executable object off |
| *(HTTP/2)*          | `windows-pe-http2`              | Options on a PE downloaded over h2c |
| *(NFS)*             | `windows-pe-nfs`                | Options on a PE read over NFSv3 |
| *(HTTP upload)*     | `windows-pe-http-upload`        | Options on a PE uploaded with PUT |
| *(split headers)*   | `windows-pe-split-headers`      | Header fields cut across TCP segments |
| *(second file)*     | `windows-pe-second-file`        | A PE that is the second file of an SMTP or HTTP transaction |
| *(prefilter)*       | `windows-pe-prefilter`          | Which rules use the exec.windows prefilter |
| *(prefilter)*       | `windows-pe-file-data-prefilter` | Prefilter rules that inspect file.data, start and end of the file |
| *(prefilter)*       | `windows-pe-file-data-prefilter-inline` | The same with `http-body-inline: yes` |
| *(bare keyword)*    | `windows-pe-large-pe-offset`    | A PE whose header starts past 64 KiB |

The signing-certificate options are `signature` (presence flag),
`cert_thumbprint`, `cert_serial`, `cert_subject`, and `cert_issuer`; the
certificate identity is matched but not cryptographically verified. Because the
certificate table and `VERSIONINFO` resource sit near the end of a PE,
`cert_*`, `file_version` and `version_info` match only once the buffer that
starts at offset 0 reaches that data; see `windows-pe-large-signed` for the
buffering settings this needs.

## Test Structure

Each test directory contains:

- `test.yaml`: expected alert counts and EVE field checks
- `test.rules`: Suricata rules exercising the keyword option(s)
- `input.pcap` or `multi_pe.pcap`: PCAP with PE files delivered over HTTP
  (the SMB, FTP-DATA and SMTP tests use the PCAP of another test instead)
- `gen_pcap.py` *(optional)*: scapy script to regenerate the PCAP (HTTP, or
  HTTP/2, NFS and HTTP upload for the tests named after them)

## PCAP Generation

Tests that use `gen_pcap.py` build minimal but structurally valid PE32 files
and deliver them inside full TCP sessions (3-way handshake, segmented
payload, FIN teardown) over HTTP, or over HTTP/2, NFS or an HTTP upload, so
that Suricata's app-layer parsers and file extraction process them.
