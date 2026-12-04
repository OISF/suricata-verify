Tests exec.windows rules that use the keyword's prefilter and inspect
file.data with `http-body-inline: yes`, as in IPS mode. The prefilter adds
such a rule once per file, so the rule is kept while the file is open and
file.data content near the end of the 66560-byte download from
`../../file-data-filesize-large-file` still matches (sids 1 and 2), also with
filestore (sid 5). Content absent from the file does not match (sid 4).
