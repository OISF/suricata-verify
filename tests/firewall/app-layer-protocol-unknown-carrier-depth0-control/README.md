Control for stream.reassembly.depth: 0, where reassembly caps nothing.

The bound on undecided data must fall back to its floor there, not to zero.
Two flows: a request split over 2 segments, and a 60 KB upload nothing can
identify. The split request must still be classified as http, and the upload
must stay undecided and accepted because it is under the floor.
