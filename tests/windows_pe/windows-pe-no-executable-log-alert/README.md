Tests the `executable` option of the eve `alert` output. With
`executable: no` there, alerts leave the `executable` object out of their
files array, while fileinfo events, which have their own `executable`
option, still carry it and `exec.windows` rules still match. Uses the
`windows-pe-import` fixture, which carries two PEs.
