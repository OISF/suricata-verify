file_data streaming MPM prefilter on HTTP/1 request bodies

Same needles as the SMTP long transfer test, but the file is an HTTP/1 POST
body, which is where file tracking hands the body to file_data as one file.
See filedata-stream-mpm-long/README.md.
