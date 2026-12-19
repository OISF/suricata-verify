Streaming MPM prefilter with a non-Hyperscan matcher.

The `file_data` prefilter streams whenever the matcher can do it, so a build
with Hyperscan support that is told to match with `mpm-algo: ac` has to keep
files on the block prefilter. Streaming needs the Hyperscan matcher, because the
per-file stream state and the stream-mode database are Hyperscan-only: with
another matcher the
file has to stay on the block prefilter instead of the code reading an
Aho-Corasick context as a Hyperscan one, which crashed a worker on the first
file that reached the prefilter.

Same capture and rules as `filedata-stream-mpm-long`, and the same alerts.
