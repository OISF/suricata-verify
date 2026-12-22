Test `from_base64` after `strip_whitespace`, which leaves the data in
the inspection buffer's own memory. A strict decode that fails partway
must leave the input as it was, with no decoded bytes written over it.
A decode that succeeds must replace the input.

Redmine ticket: https://redmine.openinfosecfoundation.org/issues/9580
