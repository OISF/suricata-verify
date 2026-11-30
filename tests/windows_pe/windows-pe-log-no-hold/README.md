Tests that logging the executable object alone does not keep the start of a
file. The PEs from `../windows-pe-tables-past-data` keep their import table
and export directory at file offset 150000, and the test turns off the HTTP
body limit. With no `exec.windows` rule loaded, the start of each file is
gone before those tables arrive, so EVE leaves their counts out.
`windows-pe-hold-with-rule` runs the same capture with a rule loaded.
