#!/bin/sh
# Run -T with a small and a large packet pool; the limit is only there to
# have the estimate logged.

for n in 1024 65534; do
    mkdir -p "${OUTPUT_DIR}/${n}"
    "${SRCDIR}/src/suricata" -T -c "${SRCDIR}/suricata.yaml" \
        -l "${OUTPUT_DIR}/${n}" --disable-detection \
        --memory-limit=64gb \
        --set app-layer.protocols.http.memcap=16mb \
        --set app-layer.protocols.ftp.memcap=16mb \
        --set max-pending-packets=${n} || exit 1
done
