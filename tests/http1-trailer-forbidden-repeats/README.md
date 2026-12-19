Forbidden trailer fields repeated across a chunked trailer section. Twelve forbidden lines
must produce one `http.request_trailer_forbidden_field` event and alert (the htp-side once
flag keeps the transaction log at a single entry), and the ordinary field that follows the
repeats must still be in the trailer buffer. Pairs the htp unit tests
`RequestTrailerForbiddenLoggedOnce` / `ResponseTrailerForbiddenLoggedOnce`.

Run with an engine that has the trailer patches.
