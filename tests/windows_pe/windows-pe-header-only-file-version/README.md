Tests that `executable.file_version` is logged when the only `exec.windows`
rule filters on header fields. The first rule to inspect a file parses its
tables and VERSIONINFO resource along with the headers and caches the
result for the EVE loggers. Uses the `windows-pe-file-version` fixture,
whose two versioned PEs carry FileVersion 6.1.7601.17514 and 10.0.19041.1.
