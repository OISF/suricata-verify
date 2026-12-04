-T creates no threads and doesn't know how many workers the capture
method starts, so its estimate leaves out the packet pools. A large
max-pending-packets adds less to the estimate than one packet pool.
