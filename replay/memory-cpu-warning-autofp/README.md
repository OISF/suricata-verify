With live capture in autofp mode and no CPU affinity, there is one
worker thread per CPU plus the receive threads. Only worker threads are
counted, so the warning about workers sharing CPUs isn't logged.
