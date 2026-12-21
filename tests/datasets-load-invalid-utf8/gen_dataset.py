#!/usr/bin/env python3
"""Write a dataset load file with a valid first record and invalid UTF-8."""
import sys

path = sys.argv[1] if len(sys.argv) > 1 else "datasets.csv"
with open(path, "wb") as f:
    f.write(b"Y3VybC83LjQzLjA=\n\xff\xfe\nmore\n")
