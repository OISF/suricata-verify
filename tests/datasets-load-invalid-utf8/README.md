# datasets-load-invalid-utf8

A dataset `load:` file with a valid first record followed by a line that is
not valid UTF-8 must fail the load at startup instead of quietly stopping
at the bad line and starting with a partially loaded dataset.

The engine reports the reader error and exits non-zero; the rule using the
dataset is not loaded. Redmine #9106.
