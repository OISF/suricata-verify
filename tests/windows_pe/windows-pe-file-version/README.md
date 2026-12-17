Tests the `file_version` option of the `exec.windows` keyword against the
FileVersion from the PE `VERSIONINFO` resource. The fixture carries two PEs
with versions 6.1.7601.17514 and 10.0.19041.1. Verifies numeric `<`/`>`
comparisons, a range (which excludes both ends), and the
`executable.file_version` EVE field.
Files without a version resource do not match a `file_version` filter.

The `input.pcap` is a frozen fixture.
