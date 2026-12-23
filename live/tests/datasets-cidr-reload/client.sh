#!/bin/bash

set -euo pipefail

socket="${OUTDIR}/suricata.socket"
eve="${OUTDIR}/eve.json"
target=10.200.0.1

sc() {
    "${SURICATASC}" -c "$1" "${socket}"
}

# run a command and require its .return to equal OK
expect_ok() {
    local json
    json=$(sc "$1")
    echo "${json}"
    test "$(jq -r '.return' <<<"${json}")" = OK
}

# run a command and require its .message to equal the expected text
expect_message() {
    local command="$1"
    local expected="$2"
    local json
    json=$(sc "${command}")
    echo "${json}"
    test "$(jq -r '.message' <<<"${json}")" = "${expected}"
}

alert_count() {
    jq -c 'select(.event_type == "alert" and .alert.signature_id == 1)' \
        "${eve}" 2>/dev/null | wc -l
}

wait_for_alerts() {
    local expected="$1"
    for _ in $(seq 1 40); do
        if [ "$(alert_count)" -ge "${expected}" ]; then
            return 0
        fi
        sleep 0.25
    done
    echo "error: expected ${expected} alerts for sid 1, got $(alert_count)"
    return 1
}

ping_once() {
    ip netns exec client0 ping -c 1 -W 1 "${target}"
}

# before the reload: the set holds 10.200.0.0/24 from cidr-1.lst
ping_once
wait_for_alerts 1
expect_message "dataset-lookup reload-cidr cidr ${target}" "item found in set"
expect_message "dataset-add reload-cidr cidr 192.168.1.0/24" "data added"
expect_message "dataset-lookup reload-cidr cidr 192.168.1.10" "item found in set"

# replace the load file and reload the rules
cp "${TESTDIR}/cidr-2.lst" "${OUTDIR}/cidr.lst"
expect_ok "reload-rules"

# after the reload: the set holds only 172.16.0.0/12 from cidr-2.lst;
# the old file entry and the unix-socket entry are gone
expect_message "dataset-lookup reload-cidr cidr 172.16.1.1" "item found in set"
expect_message "dataset-lookup reload-cidr cidr ${target}" "item not found in set"
expect_message "dataset-lookup reload-cidr cidr 192.168.1.10" "item not found in set"

# a ping after the reload no longer matches
ping_once
sleep 2
count=$(alert_count)
echo "sid 1 alerts after reload: ${count}"
test "${count}" -eq 1

expect_ok "shutdown"
