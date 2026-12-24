# Bug 8458: warn when a byte variable is read before it is set

https://redmine.openinfosecfoundation.org/issues/8458

A rule can set a byte variable in one buffer and read it in another, but
buffers are not inspected in rule order: the buffer holding the fast pattern
goes first, and app-layer buffers follow the protocol's progress. Suricata
warns at load time when a rule reads a variable in a buffer inspected before
the one that sets it.

- `bug-8458-01`: Rules that read a variable in a buffer inspected before the one
  that sets it get one warning each when they load, naming the protocols where
  that happens: a `file.data` value read in `http.uri` by one keyword and, in a
  second rule, by two, a `=>` rule that sets a value toclient and reads it
  toserver, and two buffers with the same progress where the reading one holds
  the fast pattern. `file.data` and `file.name` also share a progress value, and
  their order differs per protocol, so a value set in `file.data` and read in
  `file.name` is flagged for nfs, smb, ftp and ftp-data only. A `=>` rule whose
  toserver setter has the higher progress is not flagged, since the toserver
  half is inspected first. The fast pattern rule never alerts, while the same
  rule with the fast pattern on the setting buffer alerts on all four
  transactions. Two packet rules check the same fast pattern order for
  `ipv4.hdr` and `tcp.hdr`: with the fast pattern on `tcp.hdr`, the rule that
  reads the value there gets a warning that names no protocol, and with it on
  `ipv4.hdr` the rule gets none. Two more rules read a `file.data` value
  earlier: one in the payload, and one in a Lua script, which runs with the
  packet matches. Their warnings name the buffer as `payload` and `packet`.
  Two `=>` rules put the fast pattern on the toclient buffer, so the
  toclient pass inspects that buffer first: the one that reads a toserver
  value there gets a warning and never alerts, and the one that sets the
  value there and reads it toserver gets none and alerts on all four
  transactions. Without the warning commit: no warnings.
