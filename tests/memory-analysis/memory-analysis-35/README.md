With Landlock enabled, the rss counter and the cgroup counters, when
present, stay nonzero: the files they are read from are opened before
the sandbox is applied.
