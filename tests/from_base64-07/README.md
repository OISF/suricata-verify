Test the `bytes` boundary of `from_base64`. When `bytes` equals the input
left after `offset`, the transform decodes all of it. When `bytes` is
larger, the buffer is left undecoded and content matches the original URI.

Redmine ticket: https://redmine.openinfosecfoundation.org/issues/9580
