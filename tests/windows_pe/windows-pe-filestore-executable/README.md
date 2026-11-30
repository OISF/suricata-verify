Tests that the fileinfo records the `file-store` output writes with
`write-fileinfo` carry the executable object by default, also when nothing
else asks for it: no `exec.windows` rule is loaded, the eve `files` output
has `executable: no` and there is no eve `alert` output. The test turns off
the HTTP body limit, so file-store writes each of the two 200000-byte PEs from
`../windows-pe-tables-past-data` as it arrives and the start of the file is
gone by the time it closes: the object has to come from the parse before that.
