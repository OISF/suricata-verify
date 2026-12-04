The worker core list in worker-cpu-set only places threads: with one
core listed and no threads setting, autofp still creates one W thread
per online CPU, and --memory-analysis reports that count.
