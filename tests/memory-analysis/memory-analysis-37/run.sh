#!/bin/sh
# Run three pcap files through unix-socket mode with Landlock enabled, then
# count the cgroup files Suricata holds open and save each file's last stats.

SC="${SRCDIR}/rust/target/release/suricatasc"
[ -x "${SC}" ] || SC="${SRCDIR}/rust/target/debug/suricatasc"
SOCK="${OUTPUT_DIR}/socket"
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

i=0
while [ ! -S "${SOCK}" ] && [ $i -lt 100 ]; do
    sleep 0.2
    i=$((i + 1))
done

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
"${SC}" "${SOCK}" -c shutdown > /dev/null
wait ${pid}

for n in 1 2 3; do
    grep '"event_type":"stats"' "${OUTPUT_DIR}/pcap${n}/eve.json" | tail -n 1 \
        > "${OUTPUT_DIR}/stats${n}.json"
done
