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
    jq -c "select(.event_type == \"alert\" and .alert.signature_id == $1)" \
        "${eve}" 2>/dev/null | wc -l
}

# ping once, then require these total alert counts for sid 1, 2 and 3.
# Sid 3 alerts on every ping, so once it is there the ping was inspected.
ping_and_check() {
    ip netns exec client0 ping -c 1 -W 1 "${target}"
    for _ in $(seq 1 40); do
        if [ "$(alert_count 3)" -ge "$3" ]; then
            break
        fi
        sleep 0.25
    done
    # alerts for one packet are written together; allow for a late write
    sleep 0.5
    local got
    got="$(alert_count 1) $(alert_count 2) $(alert_count 3)"
    echo "alerts for sid 1, 2, 3: ${got}, expected $1 $2 $3"
    test "${got}" = "$1 $2 $3"
}

# the set holds only 172.16.0.0/12 from its load file
ping_and_check 0 1 1
expect_message "dataset-add yaml-cidr cidr 10.200.0.0/24" "data added"
ping_and_check 1 1 2

# change the load file, then reload the rules
echo "192.168.0.0/16" > "${OUTDIR}/cidr.lst"
expect_ok "reload-rules"

# the set is not rebuilt: it keeps both entries and ignores the new file
expect_message "dataset-lookup yaml-cidr cidr ${target}" "item found in set"
expect_message "dataset-lookup yaml-cidr cidr 172.16.1.1" "item found in set"
expect_message "dataset-lookup yaml-cidr cidr 192.168.1.1" "item not found in set"
ping_and_check 2 1 3

expect_ok "shutdown"
