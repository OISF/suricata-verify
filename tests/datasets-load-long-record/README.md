# Test Description

A dataset load file holds one record per line. The second record of
`datasets.csv` is 70000 bytes long and is not terminated by a newline.
There is no per-record length limit: the file is a regular file, so its
own size bounds the read and the record loads: startup succeeds, exit
code 0, and the first record is live enough to alert on. A non-regular
source without an end, such as `/dev/zero`, is refused at open, which
the Rust unit test in `rust/src/detect/datasets.rs` covers with a fifo.

## Related issues

https://redmine.openinfosecfoundation.org/issues/9106
