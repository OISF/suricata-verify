Tests exec.windows rules that use the keyword's prefilter and also inspect
file.data. The prefilter adds such a rule once per file, and the first
file.data inspection of the 66560-byte download from
`../../file-data-filesize-large-file` is deferred until enough of the file
arrived. The rule is kept until then, also when a file.data fast pattern rule
asks for the deferred data first in the same packet (sid 3). Content absent
from the file does not match (sid 4).
