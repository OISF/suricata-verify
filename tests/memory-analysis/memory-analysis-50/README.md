Reading a pcap, three worker threads pinned to one CPU don't log the
warning about workers sharing CPUs, since an offline run can't drop
packets.
