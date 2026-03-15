Tests that the `executable` object is logged when no `exec.windows` rule
inspects the file. `big.exe` (50000 bytes) is long enough for its buffer to
move past offset 0 before the fileinfo event is logged; the PE is parsed
into its metadata cache just before that happens, so the import and export
data and the section details are still logged. Uses the
`windows-pe-header-only-logging` fixture.
