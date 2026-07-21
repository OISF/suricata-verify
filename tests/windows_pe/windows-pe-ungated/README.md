Tests `exec.windows` rules that are not gated by `file.data`. Such a rule is
first inspected while the HTTP body is still arriving, before the
certificate table at the end of the file has been seen. The keyword asks to
be inspected again instead of ruling the file out, so the certificate
options match once the table arrives. A header field that does not match
still rules the file out at once. Uses the `windows-pe-large-signed`
fixture, a 132440-byte signed PE, with the body limits raised to 1 MB.
