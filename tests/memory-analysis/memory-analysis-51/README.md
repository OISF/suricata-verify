-T creates no threads and doesn't know how many workers the capture
method starts, so its estimate leaves out the packet pools. With a
large max-pending-packets, a limit that fits everything else passes,
whatever the number of CPUs.
