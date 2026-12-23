"""Check the exact MMS requests and alerts, including zero-alert sequences."""
import argparse
import json
import os
from pathlib import Path


def equal(actual, expected, field):
    if actual != expected:
        raise SystemExit(f"{field}: expected {expected!r}, got {actual!r}")


def check_rules():
    # The pinned runner needs a local rule file. Fail on drift from the source tree.
    source = Path(os.environ["SRCDIR"])
    files = [source / "examples/rules/mms-oper-without-sbow.rules.example",
             source / "rules/ics-dev-state-change.rules"]
    rules = [line for path in files for line in path.read_text().splitlines()
             if line.startswith("alert ")]
    here = Path(__file__).parent
    equal((here / "combined.rules").read_text().splitlines(), rules, "combined rules")
    equal((here / "reversed.rules").read_text().splitlines(), rules[::-1], "reversed rules")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("actions", nargs="+", help="One argument per request, comma-separated items")
    parser.add_argument("--missing", type=int, nargs="+", default=[], help="9000033 invoke IDs")
    parser.add_argument("--trip", type=int, nargs="+", default=[], help="9000010 invoke IDs")
    parser.add_argument("--two-flows", action="store_true")
    parser.add_argument("--same-segment", action="store_true")
    args = parser.parse_args()
    check_rules()

    with open("eve.json") as eve:
        events = [json.loads(line) for line in eve]
    requests = [e for e in events if e["event_type"] == "iec61850_mms"
                and e["iec61850_mms"]["pdu_type"] == "confirmed_request"]
    # The fixtures use globally unique, consecutive invoke IDs starting at 1.
    requests.sort(key=lambda e: e["iec61850_mms"]["invoke_id"])
    equal(len(requests), len(args.actions), "request count")
    first = requests[0]["flow_id"]
    for i, (event, action) in enumerate(zip(requests, args.actions), 1):
        pdu = event["iec61850_mms"]
        equal(pdu["invoke_id"], i, "request invoke_id")
        equal(pdu["direction"], "request", f"direction {i}")
        equal(pdu["service"], "read" if action == "read" else "write", f"service {i}")
        controls = [item["control"]["action"] for item in pdu.get("write_items", [])
                    if "control" in item]
        equal(",".join(controls) or pdu["service"], action, f"actions {i}")
        equal(event["flow_id"] != first, args.two_flows and i == 2, f"separate flow {i}")
    if args.same_segment:
        equal(len({e["pcap_cnt"] for e in requests}), 1, "packets carrying requests")

    alerts = [e for e in events if e["event_type"] == "alert"]
    expected = [(9000033, i) for i in args.missing] + [(9000010, i) for i in args.trip]
    actual = [(e["alert"]["signature_id"], e["iec61850_mms"]["invoke_id"]) for e in alerts]
    equal(sorted(actual), sorted(expected), "all (SID, invoke_id) pairs")
    for alert in alerts:
        pdu = alert["iec61850_mms"]
        request = requests[pdu["invoke_id"] - 1]
        equal(alert["direction"], "to_server", "alert direction")
        equal(alert["app_proto"], "iec61850-mms", "alert protocol")
        equal(alert["flow_id"], request["flow_id"], "alert flow_id")
        equal(pdu, request["iec61850_mms"], "alert transaction")
        equal(any(item.get("control", {}).get("action") == "operate"
                  for item in pdu["write_items"]), True, "Oper in alert")
        if alert["alert"]["signature_id"] == 9000033:
            equal(alert["alert"]["severity"], 2, "9000033 priority")
            equal(alert["alert"]["action"], "allowed", "9000033 action")


if __name__ == "__main__":
    main()
