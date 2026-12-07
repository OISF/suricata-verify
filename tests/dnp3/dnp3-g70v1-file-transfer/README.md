# dnp3: g70v1 file transfer with 1800 byte data blocks

A DNP3 master writes `elegy.txt` to an outstation. The 4227 byte file is sent as three
WRITE fragments, carried in 8, 8 and 3 DNP3 frames; each frame is a single TCP segment.
Every fragment holds one group 70 variation 1 (file object) with a single, length
prefixed 1800 (last: 627) byte data block. The outstation acknowledges each fragment with
a 70:1 object that carries the file name and the cumulative file size, but no file data.

The parser used to require a data block after the file name, so the status only response
objects failed to decode and raised `UNKNOWN_OBJECT`.

Checks:

- all six application fragments are complete and carry their 70:1 object
- the file data blocks are 1800, 1800 and 627 bytes, spelling out the 4227 byte file size
- the response objects decode with `data_size` 0 instead of raising `UNKNOWN_OBJECT`
- `dnp3_data` holds the reassembled fragment in full: `isdataat:1851` matches, and content
  from the last bytes of the first and last data block matches

The capture is the `elegy.pcapng` attachment of Redmine bug 5766, converted to pcap with
`editcap -F pcap`. It starts midstream, hence `stream.midstream`.
