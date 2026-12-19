#!/bin/sh
# Run three pcap files through unix-socket mode with Landlock enabled, then
# count the cgroup files Suricata holds open and save each file's last stats.

# a build with CARGO_BUILD_TARGET set puts it in rust/target/<target>
for SC in "${SURICATASC}" "${SRCDIR}"/rust/target/release/suricatasc \
    "${SRCDIR}"/rust/target/debug/suricatasc \
    "${SRCDIR}"/rust/target/*/release/suricatasc \
    "${SRCDIR}"/rust/target/*/debug/suricatasc; do
    [ -x "${SC}" ] && break
done
if [ ! -x "${SC}" ]; then
    echo "suricatasc not found; set SURICATASC to its path"
    exit 1
fi

# a socket path can't be longer than 107 characters, and ${OUTPUT_DIR} can be
SOCKDIR=$(mktemp -d /tmp/sv-ma37.XXXXXX) || exit 1
SOCK="${SOCKDIR}/socket"
PCAP="${TEST_DIR}/../../http2-bugfixes/input.pcap"

# Landlock allows writing the logs and reading the pcap; limit-noproc is
# off since every pcap file starts new threads
cat > "${OUTPUT_DIR}/landlock.yaml" <<EOT
%YAML 1.1
---
security:
  limit-noproc: false
  landlock:
    enabled: yes
    directories:
      write:
        - ${OUTPUT_DIR}
        - ${SOCKDIR}
      read:
        - $(dirname "${PCAP}")
        - /usr/
        - /etc/
EOT

"${SRCDIR}/src/suricata" -c "${SRCDIR}/suricata.yaml" -l "${OUTPUT_DIR}" \
    --include "${OUTPUT_DIR}/landlock.yaml" --unix-socket="${SOCK}" \
    --set resources.enabled=yes \
    > "${OUTPUT_DIR}/suricata.out" 2>&1 &
pid=$!
trap 'kill -9 ${pid} 2> /dev/null; rm -f "${SOCK}"; rmdir "${SOCKDIR}"' EXIT

i=0
while [ ! -S "${SOCK}" ] && [ $i -lt 100 ]; do
    sleep 0.2
    i=$((i + 1))
done
if [ ! -S "${SOCK}" ]; then
    echo "Suricata did not create its unix socket"
    exit 1
fi

for n in 1 2 3; do
    mkdir -p "${OUTPUT_DIR}/pcap${n}"
    "${SC}" "${SOCK}" -c "pcap-file ${PCAP} ${OUTPUT_DIR}/pcap${n}" > /dev/null
done

# wait until the queue is empty and no file is being read
i=0
while [ $i -lt 150 ]; do
    queued=$("${SC}" "${SOCK}" -c "pcap-file-number" | python3 -c 'import json,sys; print(json.load(sys.stdin)["message"])')
    current=$("${SC}" "${SOCK}" -c "pcap-current" | python3 -c 'import json,sys; print(json.load(sys.stdin)["message"])')
    [ "${queued}" = "0" ] && [ "${current}" = "None" ] && break
    sleep 0.2
    i=$((i + 1))
done

ls -l /proc/${pid}/fd | grep -c -E '/(memory\.(current|peak|max|events)|cpu\.(max|stat))$' \
    > "${OUTPUT_DIR}/cgroup-fds"
"${SC}" "${SOCK}" -c shutdown > /dev/null || exit 1

# give it 60 seconds to exit, so that a failure can't block the test run
i=0
while kill -0 ${pid} 2> /dev/null; do
    if [ $i -ge 300 ]; then
        echo "Suricata did not shut down"
        exit 1
    fi
    sleep 0.2
    i=$((i + 1))
done
wait ${pid}
trap 'rm -f "${SOCK}"; rmdir "${SOCKDIR}"' EXIT

for n in 1 2 3; do
    grep '"event_type":"stats"' "${OUTPUT_DIR}/pcap${n}/eve.json" | tail -n 1 \
        > "${OUTPUT_DIR}/stats${n}.json"
done
