# HTTP/2 Brotli memcap visibility

Redmine: https://redmine.openinfosecfoundation.org/issues/9104

Verify that exhausting the process-wide HTTP/2 Brotli allocator cap produces both
an EVE `failed_decompression` anomaly and the shipped event-rule alert, SID
2290009. This tests allocation denial, rather than rejection of an unsupported
Brotli window, invalid compressed data, or a compression bomb.

## Traffic

`input.pcap` contains real HTTP/2 traffic generated and captured in a lab.

The connection carries these requests:

1. `/control`: a small complete Brotli response, inspected successfully.
2. `/hold/0` through `/hold/14`: send only the first 64 encoded bytes of each
   response, leaving all 15 streams open. Each uses a standard 24-bit window
   and a non-final metablock. Since brotli-decompressor 6 the ring buffer grows
   on demand, so these held streams allocate small buffers instead of the full
   window.
3. `/pressure` (stream 33, EVE transaction 18): another such response. It fits
   in the remaining headroom and is decoded successfully; its first DATA frame
   and the held streams consume most of the 30000-byte cap the test sets so a
   modest capture can still reach allocation denial.
4. `/release` (stream 35, EVE transaction 19): its first DATA frame needs
   another allocation beyond the cap. Suricata reports `failed_decompression`
   and the unmodified bidirectional SID 2290009 alerts once in each direction
   for this transaction. The release requests finish the held responses; their
   decoded files must each have the expected 1,024-byte size.
5. `/recovery`: another response using the same 24-bit-window construction.
   After the held transactions are released, body inspection succeeds and
   the decoded file has the expected 1,026-byte size.

This stays well below the default 256-stream limit and does not expand enough
data to hit the compression-bomb limit. Exactly one anomaly is expected, on
the release transaction.

The capture is replayed in single runmode with checksum validation disabled.
The legacy Brotli 8 behaviour (full-window reservation, default 256 MiB cap) is
covered by `issue-9104-http2-brotli-memcap-pre-9`.
