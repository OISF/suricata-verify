Tests that `executable: no` on the `file-store` output leaves the executable
object out of the fileinfo records it writes with `write-fileinfo`. The eve
`files` output keeps its own default and still logs the object. The capture
is the two PE downloads from `../windows-pe-import`.
