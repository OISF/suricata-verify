file_data streaming MPM prefilter with a reassembly gap

One segment of the attachment is never sent, so the stored file data has a
gap and the stream cannot be fed contiguously from offset 0. The file must
fall back to the block-mode MPM and still produce the same alerts as with
streaming disabled. See filedata-stream-mpm-long/README.md.
