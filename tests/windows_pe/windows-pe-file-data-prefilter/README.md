Tests exec.windows rules that use the keyword's prefilter and also inspect
file.data. The prefilter adds such a rule once per file, so the rule is kept
while the file is open. The first file.data inspection of the 66560-byte
download from `../../file-data-filesize-large-file` is deferred until enough
of the file arrived, and the rule still matches the start of the file, also
when a file.data fast pattern rule asks for the deferred data first in the
same packet (sid 3). Content near the end of the file matches (sids 5 and 6).
Both also match with filestore (sids 7 and 8). Content absent from the file
does not match (sid 4).
