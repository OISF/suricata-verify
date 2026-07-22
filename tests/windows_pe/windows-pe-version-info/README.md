Tests the `version_info` option of the `exec.windows` keyword against the
StringFileInfo strings of the PE VERSIONINFO resource. The fixture carries two
PEs with distinct CompanyName / ProductName / OriginalFilename / FileVersion
strings. Verifies case-insensitive substring matching, keyed `Key: Value`
matching, `/pattern/flags` regex (including a `.scr` masquerade), the AND
semantics of multiple `version_info` options versus the OR semantics of a single
alternation regex, a negative test, and the `executable.version_info` EVE array of
name/value pairs.

The `input.pcap` is a frozen fixture.
