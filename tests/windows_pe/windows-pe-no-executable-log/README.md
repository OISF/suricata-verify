Tests the `executable` option of the eve `files` output. With
`executable: no` there, fileinfo events leave the `executable` object out,
while alerts, which have their own `executable` option, still carry it in
their files array and `exec.windows` rules still match. Uses the
`windows-pe-import` fixture, which carries two PEs.
