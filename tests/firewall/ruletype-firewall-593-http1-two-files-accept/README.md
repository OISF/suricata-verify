Tests a firewall accept rule on an HTTP upload with two files. The rule matches
on the first file, a.bin, in the packet that also opens the second one, b.txt.
The accept has to hold for the rest of the request body.
