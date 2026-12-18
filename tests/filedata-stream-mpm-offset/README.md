file_data streaming MPM prefilter with fast pattern offset/depth

offset/depth are compiled into the stream database as file-relative limits,
while the block path applies them to the window it scans. This rule set
exercises both, and the alerts are identical with streaming on and off.
See filedata-stream-mpm-long/README.md.
