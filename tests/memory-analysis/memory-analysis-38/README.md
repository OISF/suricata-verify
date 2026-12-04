Datasets defined in suricata.yaml are set up before the rules load, and a
rule reload doesn't copy them. --memory-analysis counts their memory, here
a dataset with 1000000 hash rows, as setup, and leaves it out of the
detection engine that the estimate counts twice.
