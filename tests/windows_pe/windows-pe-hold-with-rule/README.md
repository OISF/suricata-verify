Tests that a loaded `exec.windows` rule keeps the start of a PE until its
tables are parsed. The PEs from `../windows-pe-tables-past-data` keep their
import table and export directory at file offset 150000, and the test turns
off the HTTP body limit. EVE logs both counts and the import names.
`windows-pe-log-no-hold` runs the same capture with no such rule.
