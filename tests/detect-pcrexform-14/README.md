Test a `pcrexform` capture group that matches nothing. The buffer must
be empty afterwards, also when the URI "/" is the first data the
transform handles, before the buffer has any memory of its own.

Redmine ticket: https://redmine.openinfosecfoundation.org/issues/9581
