file_data streaming MPM prefilter with an exhausted memory cap

detect.mpm.filedata.streaming-memcap is set to 1 byte, so no stream state can
be allocated: every file falls back to the block-mode MPM and the alerts must
be unchanged. See filedata-stream-mpm-long/README.md.
